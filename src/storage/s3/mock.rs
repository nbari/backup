//! An S3 bucket on loopback for the tests: objects in memory, listing with
//! continuation tokens, conditional creates, ranges and multipart uploads,
//! answered over plain HTTP/1.1 (one request per connection). A test can put
//! a hook in front of it to answer a request its own way: another status, a
//! page it wrote, or an answer cut short.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::{
    collections::BTreeMap,
    fmt::Write as _,
    net::SocketAddr,
    sync::{Arc, Mutex},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};

pub const BUCKET: &str = "bucket";
pub const ACCOUNT: &str = "0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com";
const EU_ACCOUNT: &str = "0123456789abcdef0123456789abcdef.eu.r2.cloudflarestorage.com";
const MODIFIED: &str = "Tue, 01 Dec 2026 00:00:00 GMT";

/// A request as the bucket got it.
#[derive(Clone, Debug)]
pub struct Request {
    pub method: String,
    /// The object key: the path after the bucket, empty for the bucket.
    pub key: String,
    pub query: BTreeMap<String, String>,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

/// An answer.
#[derive(Clone, Debug)]
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn new(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    pub fn header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_string(), value.into()));
        self
    }

    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    /// An S3 error document.
    pub fn error(status: u16, code: &str) -> Self {
        Self::new(status)
            .header("Content-Type", "application/xml")
            .body(format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>{code}</Code>\
                 <Message>{code}</Message></Error>"
            ))
    }
}

/// How a request is answered.
pub enum Answer {
    Reply(Reply),
    /// Close the connection after reading the request.
    Disconnect,
    /// The head of `reply` and this many bytes of its body, then the
    /// connection is closed: an answer cut short.
    Cut(Reply, usize),
    /// `reply`, sent after this pause: [`State::late`] counts it until then.
    Late(Reply, std::time::Duration),
    /// Release a response after the test lets another request finish.
    Await(tokio::sync::oneshot::Receiver<Reply>),
}

impl From<Reply> for Answer {
    fn from(reply: Reply) -> Self {
        Self::Reply(reply)
    }
}

type Hook = Box<dyn FnMut(&Request, &mut State) -> Option<Answer> + Send>;

/// Advance only retry sleeps; loopback HTTP and request timeouts still use
/// real time. Concurrent sleepers can advance to the same instant.
pub(crate) struct RetryTime {
    start: tokio::time::Instant,
    millis: std::sync::atomic::AtomicU64,
}

impl RetryTime {
    pub(crate) fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            start: tokio::time::Instant::now(),
            millis: std::sync::atomic::AtomicU64::new(0),
        })
    }

    pub(crate) fn elapsed(&self) -> std::time::Duration {
        std::time::Duration::from_millis(self.millis.load(std::sync::atomic::Ordering::Relaxed))
    }

    pub(super) fn now(&self) -> tokio::time::Instant {
        self.start + self.elapsed()
    }

    pub(super) fn advance_to(&self, at: tokio::time::Instant) {
        let millis = u64::try_from(at.duration_since(self.start).as_millis()).unwrap_or(u64::MAX);
        self.millis
            .fetch_max(millis, std::sync::atomic::Ordering::Relaxed);
    }
}

tokio::task_local! {
    pub(crate) static RETRY_TIME: std::sync::Arc<RetryTime>;
}

/// The mode and the retain-until date an object was created with.
pub type Held = (Option<String>, Option<String>);

/// The lock headers of a create: both or neither, never a legal hold, and
/// only at a bucket with Object Lock, as AWS has it.
fn held(request: &Request, locked: bool) -> Result<Held, Reply> {
    let mode = request.headers.get("x-amz-object-lock-mode").cloned();
    let until = request
        .headers
        .get("x-amz-object-lock-retain-until-date")
        .cloned();
    let hold = request.headers.contains_key("x-amz-object-lock-legal-hold");
    if mode.is_some() != until.is_some() || hold || (mode.is_some() && !locked) {
        return Err(Reply::error(400, "InvalidRequest"));
    }
    if mode.is_some_and(|mode| mode != "COMPLIANCE" && mode != "GOVERNANCE") {
        return Err(Reply::error(400, "InvalidArgument"));
    }
    Ok((
        request.headers.get("x-amz-object-lock-mode").cloned(),
        until,
    ))
}

/// A multipart upload under way.
#[derive(Default)]
pub struct Upload {
    /// The lock it was initiated with.
    pub held: Held,
    pub key: String,
    pub parts: BTreeMap<u16, Vec<u8>>,
    /// Whether it was created for SHA-256 (`x-amz-checksum-algorithm`).
    pub sha256: bool,
    /// The SHA-256 each part was sent with, in base64.
    pub checksums: BTreeMap<u16, String>,
}

/// The SHA-256 of `body` in base64, as `x-amz-checksum-sha256` carries it.
fn sha256_of(body: &[u8]) -> String {
    use base64::Engine as _;
    use sha2::Digest as _;
    base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(body))
}

/// What a bucket with Object Lock requires of a write, as AWS does: the
/// SHA-256 checksum and its algorithm named, which the body has to match. An
/// upload in parts is created for SHA-256, sends the checksum of each part,
/// and names each one again at the completion. The refusal, if there is one.
fn checksum_refused(request: &Request) -> Option<Reply> {
    let Some(sent) = request.headers.get("x-amz-checksum-sha256") else {
        return Some(Reply::error(400, "InvalidRequest"));
    };
    if request
        .headers
        .get("x-amz-sdk-checksum-algorithm")
        .map(String::as_str)
        != Some("SHA256")
    {
        return Some(Reply::error(400, "InvalidRequest"));
    }
    (*sent != sha256_of(&request.body)).then(|| Reply::error(400, "BadDigest"))
}

/// What the bucket holds, and what it was asked.
#[derive(Default)]
pub struct State {
    pub objects: BTreeMap<String, Vec<u8>>,
    pub uploads: BTreeMap<String, Upload>,
    next_upload: u64,
    /// `METHOD key?query-names` of every request, in order.
    pub log: Vec<String>,
    /// The late answers that are not sent yet.
    pub late: usize,
    /// The answer to `GetObjectLockConfiguration`: the XML of a bucket with
    /// Object Lock, which then requires a checksum of every write; none
    /// answers that the bucket has no configuration.
    pub lock: Option<String>,
    /// The lock headers each object stored was created with.
    pub held: BTreeMap<String, Held>,
}

/// The bucket that every test can reach as the host `mock` of s3m's config
/// (and as `mirror`, another name of the same place), and that config: one server for the whole run, in a thread of its own
/// (a test's runtime may be blocked while a store is used from another).
/// What each test writes there is under a namespace of its own. A test
/// that hooks it ([`Mock::add_hook`]) answers only for the names under a
/// prefix of its own and leaves every other request to the bucket: the
/// other tests are served meanwhile, their own hooks included.
pub fn shared() -> &'static (Mock, std::path::PathBuf) {
    static SHARED: std::sync::OnceLock<(Mock, std::path::PathBuf)> = std::sync::OnceLock::new();
    SHARED.get_or_init(|| {
        let _ = (locked(), retained(), raised());
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                sender.send(Mock::start().await).unwrap();
                std::future::pending::<()>().await;
            });
        });
        let mock = receiver.recv().unwrap();
        let dir = tempfile::tempdir().unwrap().keep();
        let config = dir.join("config.yml");
        std::fs::write(
            &config,
            format!(
                "hosts:\n  mock:\n    endpoint: {0}\n    region: us-east-1\n    \
                 access_key: AKIA\n    secret_key: secret\n  mirror:\n    endpoint: {0}\n    \
                 region: us-east-1\n    access_key: AKIA\n    secret_key: secret\n  locked:\n    \
                 endpoint: {1}\n    region: us-east-1\n    access_key: AKIA\n    \
                 secret_key: secret\n  retained:\n    \
                 endpoint: {2}\n    region: us-east-1\n    access_key: AKIA\n    \
                 secret_key: secret\n  raised:\n    \
                 endpoint: {3}\n    region: us-east-1\n    access_key: AKIA\n    \
                 secret_key: secret\n  retainedmirror:\n    \
                 endpoint: {2}\n    region: us-east-1\n    access_key: AKIA\n    \
                 secret_key: secret\n  versioned:\n    endpoint: {0}\n    region: us-east-1\n    \
                  access_key: VERSIONED\n    secret_key: secret\n  giveup:\n    endpoint: {0}\n    \
                  region: us-east-1\n    access_key: GIVEUP\n    secret_key: secret\n  scheduled:\n    endpoint: {0}\n    \
                 region: us-east-1\n    access_key: SCHEDULED\n    secret_key: secret\n  cloud:\n    endpoint: https://{ACCOUNT}\n    \
                 region: auto\n    access_key: CLOUD\n    secret_key: secret\n  \
                 cloud-eu:\n    endpoint: https://{EU_ACCOUNT}\n    region: auto\n    \
                 access_key: CLOUD\n    secret_key: secret\n  \
                 {ACCOUNT}:\n    endpoint: {0}\n    region: us-east-1\n    \
                 access_key: ALIAS\n    secret_key: secret\n",
                mock.endpoint(),
                locked().endpoint(),
                retained().endpoint(),
                raised().endpoint()
            ),
        )
        .unwrap();
        (mock, config)
    })
}

/// A second bucket, as the host `locked` of the same config: one with Object
/// Lock on and a default retention, which requires a checksum of every
/// write. Tests that use it name prefixes of their own, as on [`shared`].
pub fn locked() -> &'static Mock {
    static LOCKED: std::sync::OnceLock<Mock> = std::sync::OnceLock::new();
    LOCKED.get_or_init(locked_mock)
}

/// A third bucket like [`locked`], as the host `retained`, for the tests of
/// an explicit retention: the tests that close the lock query of `locked`
/// for a while leave it alone.
pub fn retained() -> &'static Mock {
    static RETAINED: std::sync::OnceLock<Mock> = std::sync::OnceLock::new();
    RETAINED.get_or_init(locked_mock)
}

/// A fourth bucket like [`locked`], as the host `raised`, whose lock
/// configuration a test changes (an administrator raising the default): no
/// other test uses it.
pub fn raised() -> &'static Mock {
    static RAISED: std::sync::OnceLock<Mock> = std::sync::OnceLock::new();
    RAISED.get_or_init(locked_mock)
}

fn locked_mock() -> Mock {
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let mock = Mock::start().await;
            mock.state().lock = Some(DEFAULT_RETENTION.to_string());
            sender.send(mock).unwrap();
            std::future::pending::<()>().await;
        });
    });
    receiver.recv().unwrap()
}

/// A separate bucket for the R2 tests, including bucket-wide queries.
pub fn cloud() -> &'static Mock {
    static CLOUD: std::sync::OnceLock<Mock> = std::sync::OnceLock::new();
    CLOUD.get_or_init(|| {
        let mock = locked_mock();
        mock.state().lock = None;
        mock
    })
}

/// Route only these test accounts to loopback, after the real s3m endpoint
/// has been used for place checks and saved for prune classification.
pub(super) fn route(client: s3m_core::s3::S3) -> s3m_core::s3::S3 {
    use s3m_core::s3::{Credentials, Region, S3};
    if !matches!(
        client.endpoint().unwrap().domain(),
        Some(ACCOUNT | EU_ACCOUNT)
    ) {
        return client;
    }
    S3::new(
        &Credentials::new("CLOUD", &secrecy::SecretString::new("secret".into())),
        &Region::custom("auto", cloud().endpoint()),
        client.bucket().map(str::to_owned),
        false,
    )
    .strict_status()
    .without_proxy()
}

/// The configuration of the bucket of [`locked`].
pub const DEFAULT_RETENTION: &str = "<ObjectLockConfiguration>\
    <ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention>\
    <Mode>COMPLIANCE</Mode><Days>7</Days></DefaultRetention></Rule></ObjectLockConfiguration>";

/// The bucket and its server.
#[derive(Clone)]
pub struct Mock {
    pub addr: SocketAddr,
    state: Arc<Mutex<State>>,
    hook: Arc<Mutex<Option<Hook>>>,
    /// The hooks of the tests that share this bucket, each for its own
    /// names, tried before `hook`.
    added: Arc<Mutex<Vec<Hook>>>,
}

impl Mock {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock = Self {
            addr: listener.local_addr().unwrap(),
            state: Arc::default(),
            hook: Arc::default(),
            added: Arc::default(),
        };
        let server = mock.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let server = server.clone();
                tokio::spawn(async move { server.serve(stream).await });
            }
        });
        mock
    }

    pub fn endpoint(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Answer requests with `hook` first: what it answers is sent, `None`
    /// leaves the request to the bucket.
    pub fn hook(&self, hook: impl FnMut(&Request, &mut State) -> Option<Answer> + Send + 'static) {
        *self.hook.lock().unwrap() = Some(Box::new(hook));
    }

    /// Answer requests with `hook` before the hooks added earlier and the one
    /// of [`Mock::hook`]: on a bucket that tests share, each adds its own,
    /// which answers only for the names under a prefix of its own.
    pub fn add_hook(
        &self,
        hook: impl FnMut(&Request, &mut State) -> Option<Answer> + Send + 'static,
    ) {
        self.added.lock().unwrap().insert(0, Box::new(hook));
    }

    pub fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    async fn serve(&self, stream: TcpStream) {
        let mut stream = BufReader::new(stream);
        let Some(request) = read_request(&mut stream).await else {
            return;
        };
        let answer = {
            let mut state = self.state.lock().unwrap();
            let names: Vec<&str> = request.query.keys().map(String::as_str).collect();
            let entry = format!("{} {}?{}", request.method, request.key, names.join("&"));
            state.log.push(entry);
            let hooked = self
                .added
                .lock()
                .unwrap()
                .iter_mut()
                .find_map(|hook| hook(&request, &mut state))
                .or_else(|| {
                    self.hook
                        .lock()
                        .unwrap()
                        .as_mut()
                        .and_then(|hook| hook(&request, &mut state))
                });
            let answer = hooked.unwrap_or_else(|| state.answer(&request).into());
            if matches!(answer, Answer::Late(..)) {
                state.late += 1;
            }
            answer
        };
        let head_only = request.method == "HEAD";
        let (reply, cut) = match answer {
            Answer::Reply(reply) => (reply, None),
            Answer::Disconnect => return,
            Answer::Await(reply) => match reply.await {
                Ok(reply) => (reply, None),
                Err(_) => return,
            },
            Answer::Cut(reply, len) => (reply, Some(len)),
            Answer::Late(reply, pause) => {
                tokio::time::sleep(pause).await;
                let _ = write_reply(stream.get_mut(), &reply, head_only, None).await;
                self.state.lock().unwrap().late -= 1;
                return;
            }
        };
        let _ = write_reply(stream.get_mut(), &reply, head_only, cut).await;
    }
}

async fn read_request(stream: &mut BufReader<TcpStream>) -> Option<Request> {
    let mut line = String::new();
    stream.read_line(&mut line).await.ok()?;
    let mut words = line.split_whitespace();
    let method = words.next()?.to_string();
    let target = words.next()?.to_string();
    let mut headers = BTreeMap::new();
    loop {
        let mut line = String::new();
        stream.read_line(&mut line).await.ok()?;
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':')?;
        headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
    }
    let len: usize = headers
        .get("content-length")
        .and_then(|len| len.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0; len];
    stream.read_exact(&mut body).await.ok()?;
    let (path, query) = target.split_once('?').unwrap_or((&target, ""));
    let key = path
        .strip_prefix(&format!("/{BUCKET}"))?
        .trim_start_matches('/');
    let query = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            (decode(name), decode(value))
        })
        .collect();
    Some(Request {
        method,
        key: decode(key),
        query,
        headers,
        body,
    })
}

fn decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%'
            && at + 2 < bytes.len()
            && let Ok(byte) = u8::from_str_radix(&text[at + 1..at + 3], 16)
        {
            out.push(byte);
            at += 3;
            continue;
        }
        out.push(if bytes[at] == b'+' { b' ' } else { bytes[at] });
        at += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn write_reply(
    stream: &mut TcpStream,
    reply: &Reply,
    head_only: bool,
    cut: Option<usize>,
) -> std::io::Result<()> {
    let mut head = format!("HTTP/1.1 {} X\r\nConnection: close\r\n", reply.status);
    // A `Content-Length` of `none` is left out: the body ends where the
    // connection does.
    let has_len = reply
        .headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("content-length"));
    for (name, value) in &reply.headers {
        if !(name.eq_ignore_ascii_case("content-length") && value == "none") {
            let _ = write!(head, "{name}: {value}\r\n");
        }
    }
    if !has_len {
        let _ = write!(head, "Content-Length: {}\r\n", reply.body.len());
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    if !head_only {
        let len = cut.unwrap_or(reply.body.len()).min(reply.body.len());
        stream.write_all(&reply.body[..len]).await?;
    }
    stream.flush().await?;
    stream.shutdown().await
}

pub(crate) fn etag(bytes: &[u8]) -> String {
    format!("\"{}\"", &blake3::hash(bytes).to_hex()[..32])
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

impl State {
    /// R2 answers captured 2026-12-20, with the requested keys substituted.
    /// A locked overwrite is refused before the precondition is evaluated.
    pub fn r2_rule(&mut self, request: &Request, locked: impl Fn(&str) -> bool) -> Option<Answer> {
        if request.query.contains_key("delete") {
            return Some(self.delete_objects(request, locked).into());
        }
        let overwrite = match request.method.as_str() {
            "PUT" => !request.query.contains_key("partNumber"),
            "POST" => request.query.contains_key("uploadId"),
            "DELETE" => true,
            _ => false,
        };
        if !overwrite || !self.objects.contains_key(&request.key) {
            return None;
        }
        if locked(&request.key) {
            return Some(Reply::new(409).body(
                r#"<?xml version="1.0" encoding="UTF-8"?><Error><Code>ObjectLockedByBucketPolicy</Code><Message>The object is locked by the bucket policy.</Message></Error>"#,
            ).into());
        }
        // Completion refused with 412 still leaves an upload to abort.
        request.headers.contains_key("if-none-match").then(|| Reply::new(412).body(
            r#"<?xml version="1.0" encoding="UTF-8"?><Error><Code>PreconditionFailed</Code><Message>At least one of the pre-conditions you specified did not hold.</Message></Error>"#,
        ).into())
    }

    /// The bucket's own answer to `request`.
    pub fn answer(&mut self, request: &Request) -> Reply {
        let q = &request.query;
        match (request.method.as_str(), request.key.is_empty()) {
            ("GET", true) if q.contains_key("uploads") => self.uploads_page(request),
            ("GET", true) if q.contains_key("versioning") => {
                Reply::new(200).body(if self.lock.is_some() {
                    "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>"
                } else {
                    "<VersioningConfiguration/>"
                })
            }
            ("GET", true) if q.contains_key("versions") => {
                let prefix = q.get("prefix").cloned().unwrap_or_default();
                Reply::new(200).body(format!(
                    "<ListVersionsResult><Name>{BUCKET}</Name><Prefix>{}</Prefix>\
                     <KeyMarker/><VersionIdMarker/><MaxKeys>1000</MaxKeys>\
                     <IsTruncated>false</IsTruncated></ListVersionsResult>",
                    escape(&prefix)
                ))
            }
            ("GET", true) if q.contains_key("object-lock") => match &self.lock {
                Some(xml) => Reply::new(200).body(xml.clone()),
                None => Reply::error(404, "ObjectLockConfigurationNotFoundError"),
            },
            ("POST", true) if q.contains_key("delete") => self.delete_objects(request, |_| false),
            ("GET", true) => self.page(request),
            ("HEAD", false) => match self.objects.get(&request.key) {
                Some(bytes) => Reply::new(200)
                    .header("Content-Length", bytes.len().to_string())
                    .header("ETag", etag(bytes))
                    .header("Last-Modified", MODIFIED),
                None => Reply::new(404),
            },
            ("GET", false) => self.get(request),
            ("PUT", false) if q.contains_key("uploadId") => self.part(request),
            ("PUT", false) => self.put(request),
            ("POST", false) if q.contains_key("uploads") => self.create_upload(request),
            ("POST", false) if q.contains_key("uploadId") => self.complete(request),
            ("DELETE", false) if q.contains_key("uploadId") => {
                match self.uploads.remove(&q["uploadId"]) {
                    Some(_) => Reply::new(204),
                    None => Reply::error(404, "NoSuchUpload"),
                }
            }
            ("DELETE", false) => {
                self.objects.remove(&request.key);
                Reply::new(204)
            }
            _ => Reply::error(400, "InvalidRequest"),
        }
    }

    fn delete_objects(&mut self, request: &Request, locked: impl Fn(&str) -> bool) -> Reply {
        let Ok(body) = std::str::from_utf8(&request.body) else {
            return Reply::error(400, "InvalidRequest");
        };
        let mut reader = quick_xml::Reader::from_str(body);
        let mut xml = String::from(
            r#"<?xml version="1.0" encoding="UTF-8"?><DeleteResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">"#,
        );
        let mut errors = String::new();
        loop {
            match reader.read_event() {
                Ok(quick_xml::events::Event::Start(start)) if start.name().as_ref() == "Key" => {
                    let Ok(key) = reader.read_text(quick_xml::name::QName("Key")) else {
                        return Reply::error(400, "InvalidRequest");
                    };
                    let Ok(key) = quick_xml::escape::unescape(&key) else {
                        return Reply::error(400, "InvalidRequest");
                    };
                    if locked(&key) {
                        let _ = write!(
                            errors,
                            "<Error><Key>{}</Key><Code>ObjectLockedByBucketPolicy</Code>\
                            <Message>The object is locked by the bucket policy.</Message></Error>",
                            escape(&key)
                        );
                        continue;
                    }
                    self.objects.remove(key.as_ref());
                    let _ = write!(xml, "<Deleted><Key>{}</Key></Deleted>", escape(&key));
                }
                Ok(quick_xml::events::Event::Eof) => break,
                Err(_) => return Reply::error(400, "InvalidRequest"),
                Ok(_) => {}
            }
        }
        xml.push_str(&errors);
        xml.push_str("</DeleteResult>");
        Reply::new(200).body(xml)
    }

    fn get(&self, request: &Request) -> Reply {
        let Some(bytes) = self.objects.get(&request.key) else {
            return Reply::error(404, "NoSuchKey");
        };
        let Some(range) = request.headers.get("range") else {
            return Reply::new(200)
                .header("ETag", etag(bytes))
                .header("Last-Modified", MODIFIED)
                .body(bytes.clone());
        };
        let spec = range.strip_prefix("bytes=").unwrap_or_default();
        let (start, end) = spec.split_once('-').unwrap_or(("", ""));
        let start: usize = start.parse().unwrap_or(0);
        let end: usize = end
            .parse::<usize>()
            .map_or(bytes.len(), |end| end + 1)
            .min(bytes.len());
        if start >= end {
            return Reply::error(416, "InvalidRange");
        }
        Reply::new(206)
            .header(
                "Content-Range",
                format!("bytes {start}-{}/{}", end - 1, bytes.len()),
            )
            .header("ETag", etag(bytes))
            .body(bytes[start..end].to_vec())
    }

    fn put(&mut self, request: &Request) -> Reply {
        if self.lock.is_some()
            && let Some(refused) = checksum_refused(request)
        {
            return refused;
        }
        if request.headers.get("if-none-match").map(String::as_str) == Some("*")
            && self.objects.contains_key(&request.key)
        {
            return Reply::error(412, "PreconditionFailed");
        }
        let held = match held(request, self.lock.is_some()) {
            Ok(held) => held,
            Err(refused) => return refused,
        };
        let tag = etag(&request.body);
        self.held.insert(request.key.clone(), held);
        self.objects
            .insert(request.key.clone(), request.body.clone());
        Reply::new(200).header("ETag", tag)
    }

    fn create_upload(&mut self, request: &Request) -> Reply {
        let sha256 = request
            .headers
            .get("x-amz-checksum-algorithm")
            .is_some_and(|algorithm| algorithm == "SHA256");
        if self.lock.is_some() && !sha256 {
            return Reply::error(400, "InvalidRequest");
        }
        let held = match held(request, self.lock.is_some()) {
            Ok(held) => held,
            Err(refused) => return refused,
        };
        self.next_upload += 1;
        let id = format!("upload-{}", self.next_upload);
        self.uploads.insert(
            id.clone(),
            Upload {
                held,
                key: request.key.clone(),
                parts: BTreeMap::new(),
                sha256,
                checksums: BTreeMap::new(),
            },
        );
        Reply::new(200).body(format!(
            "<InitiateMultipartUploadResult><Bucket>{BUCKET}</Bucket><Key>{}</Key>\
             <UploadId>{id}</UploadId></InitiateMultipartUploadResult>",
            escape(&request.key)
        ))
    }

    fn part(&mut self, request: &Request) -> Reply {
        let number: u16 = request.query["partNumber"].parse().unwrap_or(0);
        let Some(upload) = self.uploads.get_mut(&request.query["uploadId"]) else {
            return Reply::error(404, "NoSuchUpload");
        };
        if upload.sha256 {
            if let Some(refused) = checksum_refused(request) {
                return refused;
            }
            upload.checksums.insert(number, sha256_of(&request.body));
        }
        upload.parts.insert(number, request.body.clone());
        Reply::new(200).header("ETag", etag(&request.body))
    }

    fn complete(&mut self, request: &Request) -> Reply {
        let id = &request.query["uploadId"];
        if !self.uploads.contains_key(id) {
            return Reply::error(404, "NoSuchUpload");
        }
        if request.headers.get("if-none-match").map(String::as_str) == Some("*")
            && self.objects.contains_key(&request.key)
        {
            self.uploads.remove(id);
            return Reply::error(412, "PreconditionFailed");
        }
        let body = String::from_utf8_lossy(&request.body);
        let numbers: Vec<u16> = body
            .split("<PartNumber>")
            .skip(1)
            .filter_map(|rest| rest.split('<').next()?.parse().ok())
            .collect();
        let upload = self.uploads.remove(id).unwrap_or_default();
        if upload.sha256 {
            let named: Vec<(u16, Option<String>)> = body
                .split("<Part>")
                .skip(1)
                .filter_map(|part| {
                    let number = part.split("<PartNumber>").nth(1)?.split('<').next()?;
                    let checksum = part
                        .split("<ChecksumSHA256>")
                        .nth(1)
                        .and_then(|rest| rest.split('<').next())
                        .map(str::to_string);
                    Some((number.parse().ok()?, checksum))
                })
                .collect();
            let consecutive = numbers
                .iter()
                .zip(1_u16..)
                .all(|(number, expected)| *number == expected);
            let matching = named
                .iter()
                .all(|(number, checksum)| checksum.as_ref() == upload.checksums.get(number));
            if !consecutive || named.len() != numbers.len() || !matching {
                return Reply::error(400, "InvalidPart");
            }
        }
        let mut bytes = Vec::new();
        for number in numbers {
            match upload.parts.get(&number) {
                Some(part) => bytes.extend_from_slice(part),
                None => return Reply::error(400, "InvalidPart"),
            }
        }
        let tag = etag(&bytes);
        self.held.insert(request.key.clone(), upload.held);
        self.objects.insert(request.key.clone(), bytes);
        Reply::new(200).body(format!(
            "<CompleteMultipartUploadResult><Bucket>{BUCKET}</Bucket><Key>{}</Key>\
             <ETag>{}</ETag></CompleteMultipartUploadResult>",
            escape(&request.key),
            escape(&tag)
        ))
    }

    /// A page of `ListObjectsV2`: the token is the last key of the page before.
    fn page(&self, request: &Request) -> Reply {
        let q = &request.query;
        let prefix = q.get("prefix").cloned().unwrap_or_default();
        let max: usize = q
            .get("max-keys")
            .and_then(|m| m.parse().ok())
            .unwrap_or(1000);
        let token = q.get("continuation-token");
        let start = q.get("start-after");
        let after = token
            .map(|token| token.trim_start_matches("t:").to_string())
            .or_else(|| start.cloned());
        let keys: Vec<(&String, &Vec<u8>)> = self
            .objects
            .iter()
            .filter(|(key, _)| key.starts_with(&prefix))
            .filter(|(key, _)| after.as_ref().is_none_or(|after| *key > after))
            .collect();
        let page = &keys[..keys.len().min(max)];
        let truncated = keys.len() > page.len();
        let mut xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><Name>{BUCKET}</Name>\
             <Prefix>{}</Prefix><MaxKeys>{max}</MaxKeys><KeyCount>{}</KeyCount>\
             <IsTruncated>{truncated}</IsTruncated>",
            escape(&prefix),
            page.len()
        );
        if let Some(token) = token {
            let _ = write!(
                xml,
                "<ContinuationToken>{}</ContinuationToken>",
                escape(token)
            );
        }
        if let Some(start) = start {
            let _ = write!(xml, "<StartAfter>{}</StartAfter>", escape(start));
        }
        if truncated && let Some((last, _)) = page.last() {
            let _ = write!(
                xml,
                "<NextContinuationToken>t:{}</NextContinuationToken>",
                escape(last)
            );
        }
        for (key, bytes) in page {
            let _ = write!(
                xml,
                "<Contents><Key>{}</Key><LastModified>2026-12-01T00:00:00.000Z</LastModified>\
                 <ETag>{}</ETag><Size>{}</Size><StorageClass>STANDARD</StorageClass></Contents>",
                escape(key),
                escape(&etag(bytes)),
                bytes.len()
            );
        }
        xml.push_str("</ListBucketResult>");
        Reply::new(200)
            .header("Content-Type", "application/xml")
            .body(xml)
    }

    /// A page of the uploads under `prefix`, in the order of key then id,
    /// after the markers, as S3 gives it.
    fn uploads_page(&self, request: &Request) -> Reply {
        let q = &request.query;
        let get = |name: &str| q.get(name).cloned().unwrap_or_default();
        let (prefix, key_marker, id_marker) =
            (get("prefix"), get("key-marker"), get("upload-id-marker"));
        let max = q
            .get("max-uploads")
            .and_then(|max| max.parse::<usize>().ok())
            .unwrap_or(1000);
        let mut all: Vec<(&str, &str)> = self
            .uploads
            .iter()
            .map(|(id, upload)| (upload.key.as_str(), id.as_str()))
            .filter(|(key, _)| key.starts_with(&prefix))
            .filter(|&(key, id)| {
                key_marker.is_empty() || (key, id) > (key_marker.as_str(), id_marker.as_str())
            })
            .collect();
        all.sort_unstable();
        let truncated = all.len() > max;
        all.truncate(max);
        let mut xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListMultipartUploadsResult>\
             <Bucket>{BUCKET}</Bucket><Prefix>{}</Prefix><KeyMarker>{}</KeyMarker>\
             <UploadIdMarker>{}</UploadIdMarker><MaxUploads>{max}</MaxUploads>\
             <IsTruncated>{truncated}</IsTruncated>",
            escape(&prefix),
            escape(&key_marker),
            escape(&id_marker)
        );
        if truncated && let Some((key, id)) = all.last() {
            let _ = write!(
                xml,
                "<NextKeyMarker>{}</NextKeyMarker><NextUploadIdMarker>{id}</NextUploadIdMarker>",
                escape(key)
            );
        }
        for (key, id) in all {
            let _ = write!(
                xml,
                "<Upload><Key>{}</Key><UploadId>{id}</UploadId>\
                 <Initiated>2026-12-01T00:00:00.000Z</Initiated></Upload>",
                escape(key)
            );
        }
        xml.push_str("</ListMultipartUploadsResult>");
        Reply::new(200).body(xml)
    }
}
