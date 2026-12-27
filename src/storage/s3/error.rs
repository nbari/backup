//! What an S3 destination's failure is, as backup's own error: the
//! operation, the destination by its label, the object, and a kind. Of an
//! error of the S3 client only the status and a code from a fixed list are
//! kept: never its message (an S3 `SignatureDoesNotMatch` echoes the string
//! that was signed), a URL, a header or a body.

use s3m_core::s3::Error as ClientError;
use std::fmt;

/// What was being done.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Op {
    Head,
    List,
    Get,
    Put,
    Create,
    Upload,
    Complete,
    Abort,
    Delete,
}

impl fmt::Display for Op {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Head => "look at",
            Self::List => "list",
            Self::Get => "read",
            Self::Put => "write",
            Self::Create => "create",
            Self::Upload => "upload a part of",
            Self::Complete => "complete the upload of",
            Self::Abort => "abort the upload of",
            Self::Delete => "delete",
        })
    }
}

/// The codes an error keeps: the ones the store acts on or that say what to
/// do. Any other code is dropped, as the text of the error is.
const CODES: [&str; 17] = [
    "AccessDenied",
    "ConditionalRequestConflict",
    "ExpiredToken",
    "InternalError",
    "InvalidAccessKeyId",
    "InvalidBucketName",
    "InvalidToken",
    "NoSuchBucket",
    "NoSuchKey",
    "NoSuchUpload",
    "PreconditionFailed",
    "RequestTimeTooSkewed",
    "RequestTimeout",
    "ServiceUnavailable",
    "SignatureDoesNotMatch",
    "SlowDown",
    "TooManyRequests",
];

/// What went wrong.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// No object at the name (a 404 that is not about the bucket).
    NotFound,
    /// The bucket is not there.
    NoSuchBucket,
    /// The multipart upload is not there (completed or aborted already).
    NoSuchUpload,
    /// The keys are refused, or not allowed to do this.
    AccessDenied,
    /// The S3 admin credentials were refused or lack the required grant.
    AdminAccessDenied,
    /// Prune's delete was denied with the destination's configured key.
    DestinationDeleteDenied,
    /// The provider does not implement the requested operation.
    Unsupported,
    /// A refusal that is not an access denial of keys the provider
    /// authenticated (see [`Kind::of_denial`]): its status, and its code when
    /// the code is one that is kept.
    NotAccepted(u16, Option<&'static str>),
    /// The same refusal when using the explicit prune credentials.
    AdminNotAccepted(u16, Option<&'static str>),
    /// The server asks to slow down.
    Throttled,
    /// An error of the server (5xx).
    Server(u16),
    /// No answer in time.
    Timeout,
    /// A connection could not be made before sending the request.
    Unreachable,
    /// The connection failed before a response was received.
    Transport,
    /// An object response began but its body could not be read in full.
    BodyInterrupted,
    /// The answer does not say what it has to: what is wrong with it.
    Protocol(&'static str),
    /// `If-None-Match` failed: an object is at the name (412).
    Precondition,
    /// A conditional write raced another request (409
    /// `ConditionalRequestConflict`).
    Conflict,
    /// A delete acknowledged a version or delete marker.
    VersionedDelete,
    /// An object response contradicts R2's unversioned contract.
    VersionedObject,
    /// R2 refused a delete or create challenge under a bucket rule.
    BucketLock,
    /// A redirect, which is never followed.
    Redirect(u16),
    /// Another refusal, with its code when the code is one that is kept.
    Status(u16, Option<&'static str>),
    /// A request that could not be made, or a local failure.
    Local,
}

impl Kind {
    /// The kind of an error of the S3 client.
    #[must_use]
    pub fn of(err: &ClientError) -> Self {
        match err {
            ClientError::Api(api) => Self::of_status(api.status, err.code()),
            ClientError::Http(err) if err.is_builder() => Self::Local,
            ClientError::Http(err) if err.is_connect() => Self::Unreachable,
            // For managed transport errors, this checks only is_connect.
            ClientError::Transport { .. } if err.nothing_sent() => Self::Unreachable,
            ClientError::ResponseTimeout {
                phase: "connect", ..
            } => Self::Unreachable,
            ClientError::ResponseTimeout { .. } => Self::Timeout,
            ClientError::Http(err) if err.is_timeout() => Self::Timeout,
            // A body cut short is told as one that cannot be decoded: it is
            // the connection that failed.
            ClientError::Transport { .. } | ClientError::Http(_) => Self::Transport,
            ClientError::Xml(_) => Self::Protocol("an answer that is not the XML it should be"),
            ClientError::Header(_) => Self::Protocol("a header that cannot be read"),
            ClientError::Other(_) => Self::Protocol("an answer that cannot be told"),
            _ => Self::Local,
        }
    }

    /// The kind of an answer with `status` and the code `code`.
    #[must_use]
    ///
    /// A redirect is one whatever its code: it is never followed or retried.
    /// A refusal (401, 403, or a code that refuses the keys) is one whatever
    /// else it says. A code that tells a state of the object counts only with
    /// the status it is documented with, or in a `200` (an error in a
    /// completion); then the status.
    pub fn of_status(status: u16, code: Option<&str>) -> Self {
        let code = code.and_then(|code| CODES.into_iter().find(|kept| *kept == code));
        if (300..=399).contains(&status) {
            return Self::Redirect(status);
        }
        match (status, code) {
            (401 | 403, _)
            | (_, Some("AccessDenied" | "SignatureDoesNotMatch" | "InvalidAccessKeyId")) => {
                Self::AccessDenied
            }
            (200 | 404, Some("NoSuchBucket")) => Self::NoSuchBucket,
            (200 | 404, Some("NoSuchUpload")) => Self::NoSuchUpload,
            (404, _) => Self::NotFound,
            (412, _) | (200, Some("PreconditionFailed")) => Self::Precondition,
            (200 | 409, Some("ConditionalRequestConflict")) => Self::Conflict,
            // Any other 409 is not tried again, whatever its code.
            (409, _) => Self::Status(status, code),
            (429, _) | (_, Some("SlowDown" | "TooManyRequests")) => Self::Throttled,
            (_, Some("RequestTimeout")) => Self::Timeout,
            (_, Some("InternalError")) => Self::Server(500),
            (_, Some("ServiceUnavailable")) => Self::Server(503),
            (500..=599, _) => Self::Server(status),
            _ => Self::Status(status, code),
        }
    }

    /// The kind of `err` where an access denial of keys the provider
    /// authenticated has to be told from every other refusal (the probes of
    /// `verify --protection`, the sweep of an admission): a 403 with the code
    /// `AccessDenied` is [`Kind::AccessDenied`], as `RustFS` and AWS S3 answer a
    /// request a policy does not allow. Any other answer that [`Kind::of`]
    /// takes for a refusal (a 401, a signature or a key that is not taken, an
    /// expired token, a clock too far off, a 403 without that code) is
    /// [`Kind::NotAccepted`]; anything else is what [`Kind::of`] says.
    #[must_use]
    pub fn of_denial(err: &ClientError) -> Self {
        match err {
            ClientError::Api(api) => Self::of_denial_status(api.status, err.code()),
            _ => Self::of(err),
        }
    }

    /// Apply the same strict rule to errors parsed from a control response.
    pub(super) fn of_denial_status(status: u16, code: Option<&str>) -> Self {
        match Self::of_status(status, code) {
            Self::AccessDenied if (status, code) != (403, Some("AccessDenied")) => {
                let kept = code.and_then(|code| CODES.into_iter().find(|kept| *kept == code));
                Self::NotAccepted(status, kept)
            }
            kind => kind,
        }
    }

    /// Whether the keys were refused: a right they were not given.
    #[must_use]
    pub const fn refuses_keys(self) -> bool {
        matches!(self, Self::AccessDenied | Self::AdminAccessDenied)
    }

    /// Whether a request that failed so may be sent again: the connection,
    /// time, throttling, and the server's own failures.
    #[must_use]
    pub const fn is_transient(self) -> bool {
        matches!(
            self,
            Self::Unreachable
                | Self::Transport
                | Self::BodyInterrupted
                | Self::Timeout
                | Self::Throttled
                | Self::Server(500 | 502..=504)
        )
    }

    pub(super) const fn connection_lost(self) -> bool {
        matches!(
            self,
            Self::Unreachable | Self::Transport | Self::BodyInterrupted
        )
    }
}

impl From<ClientError> for Kind {
    fn from(err: ClientError) -> Self {
        Self::of(&err)
    }
}

/// An error while a body is read: the connection, or the time. reqwest
/// tells a body that ends before its length as one it cannot decode, but
/// what was cut is the connection, and the read may go on.
impl From<reqwest::Error> for Kind {
    fn from(_: reqwest::Error) -> Self {
        Self::BodyInterrupted
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("there is no object at its name"),
            Self::NoSuchBucket => f.write_str("the bucket is not there"),
            Self::NoSuchUpload => f.write_str("the upload is not there"),
            Self::AccessDenied => {
                f.write_str("access denied: check the keys of the host in s3m's config.yml")
            }
            Self::AdminAccessDenied => f.write_str(
                "access denied by S3: check the credentials and grants in the S3 admin config",
            ),
            Self::DestinationDeleteDenied => f.write_str(
                "S3 refused deletion with the destination key; retry with --s3-admin-config FILE",
            ),
            Self::Unsupported => f.write_str("the S3 provider does not support this operation"),
            Self::NotAccepted(_, Some("RequestTimeTooSkewed"))
            | Self::AdminNotAccepted(_, Some("RequestTimeTooSkewed"))
            | Self::Status(_, Some("RequestTimeTooSkewed")) => clock_advice(f, None),
            Self::NotAccepted(status, code) | Self::AdminNotAccepted(status, code) => {
                write!(f, "the keys were not accepted ({status}")?;
                if let Some(code) = code {
                    write!(f, " {code}")?;
                }
                if matches!(self, Self::AdminNotAccepted(..)) {
                    f.write_str("): check the credentials in the S3 admin config")
                } else {
                    f.write_str("): check the keys of the host in s3m's config.yml")
                }
            }
            Self::Throttled => f.write_str("the server asks to slow down"),
            Self::Server(status) => write!(f, "an error of the server ({status})"),
            Self::Timeout => f.write_str("no answer in time"),
            Self::BodyInterrupted => f.write_str("the response body was interrupted"),
            Self::Unreachable => f.write_str("the connection failed before sending the request"),
            Self::Transport => f.write_str("the connection failed"),
            Self::Protocol(what) => write!(f, "{what}"),
            Self::Precondition => f.write_str("an object is at its name already"),
            Self::Conflict => f.write_str("another request for the name was under way"),
            Self::BucketLock => f.write_str("R2 bucket lock"),
            Self::VersionedObject => f.write_str("unexpected version evidence at R2"),
            Self::VersionedDelete => {
                f.write_str("the delete result acknowledges a version or delete marker")
            }
            Self::Redirect(status) => write!(f, "a redirect ({status}), which is not followed"),
            Self::Status(status, Some(code)) => write!(f, "refused ({status} {code})"),
            Self::Status(status, None) => write!(f, "refused ({status})"),
            Self::Local => f.write_str("the request could not be made"),
        }
    }
}

fn clock_advice(f: &mut fmt::Formatter<'_>, minutes: Option<i64>) -> fmt::Result {
    f.write_str("the server refused the request because this machine's clock is off")?;
    if let Some(minutes) = minutes {
        let direction = if minutes > 0 { "ahead" } else { "behind" };
        write!(f, " (about {} minutes {direction})", minutes.unsigned_abs())?;
    }
    f.write_str("; set this machine's clock")
}

/// A failure at an S3 destination.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct S3Error {
    /// What was being done.
    pub op: Op,
    /// The destination, by its label.
    pub destination: String,
    /// The object, as a message names it.
    pub object: String,
    /// What went wrong.
    pub kind: Kind,
    /// Signed minutes from a HEAD's Date, used only for advice.
    pub(crate) clock_skew: Option<i64>,
    /// The body explicitly named a clock refusal.
    pub(crate) clock_refused: bool,
}

impl fmt::Display for S3Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "could not {} {} at {}: ",
            self.op, self.object, self.destination
        )?;
        if self.clock_refused || self.clock_skew.is_some() {
            return clock_advice(f, self.clock_skew);
        }
        self.kind.fmt(f)
    }
}

impl std::error::Error for S3Error {}

#[cfg(test)]
mod tests {
    use super::*;
    use s3m_core::s3::error::ApiError;

    fn api(status: u16, code: &str, message: &str) -> ClientError {
        ClientError::Api(ApiError {
            status,
            code: Some(code.to_string()),
            message: Some(message.to_string()),
            details: format!("{status} {code} {message}"),
        })
    }

    #[test]
    fn an_answer_is_told_by_its_status_and_code() {
        let kinds = [
            (404, "NoSuchKey", Kind::NotFound),
            (404, "NoSuchBucket", Kind::NoSuchBucket),
            (404, "NoSuchUpload", Kind::NoSuchUpload),
            (403, "SignatureDoesNotMatch", Kind::AccessDenied),
            (412, "PreconditionFailed", Kind::Precondition),
            (409, "ConditionalRequestConflict", Kind::Conflict),
            (409, "OperationAborted", Kind::Status(409, None)),
            (503, "SlowDown", Kind::Throttled),
            (429, "Other", Kind::Throttled),
            (400, "RequestTimeout", Kind::Timeout),
            (403, "RequestTimeout", Kind::AccessDenied),
            (403, "RequestTimeTooSkewed", Kind::AccessDenied),
            (
                400,
                "RequestTimeTooSkewed",
                Kind::Status(400, Some("RequestTimeTooSkewed")),
            ),
            (500, "InternalError", Kind::Server(500)),
            (301, "PermanentRedirect", Kind::Redirect(301)),
            (307, "SlowDown", Kind::Redirect(307)),
            (400, "InvalidArgument", Kind::Status(400, None)),
            (500, "SignatureDoesNotMatch", Kind::AccessDenied),
            // A refusal is one whatever its code says.
            (403, "PreconditionFailed", Kind::AccessDenied),
            (403, "NoSuchKey", Kind::AccessDenied),
            (401, "NoSuchUpload", Kind::AccessDenied),
            // A state of the object only with its own status.
            (400, "NoSuchUpload", Kind::Status(400, Some("NoSuchUpload"))),
            (
                400,
                "PreconditionFailed",
                Kind::Status(400, Some("PreconditionFailed")),
            ),
            (500, "ConditionalRequestConflict", Kind::Server(500)),
            (409, "SlowDown", Kind::Status(409, Some("SlowDown"))),
            // An error in a 200 is what its code says.
            (200, "PreconditionFailed", Kind::Precondition),
            (200, "NoSuchUpload", Kind::NoSuchUpload),
            (200, "ConditionalRequestConflict", Kind::Conflict),
            (200, "AccessDenied", Kind::AccessDenied),
            (200, "InternalError", Kind::Server(500)),
            (200, "Unknown", Kind::Status(200, None)),
        ];
        for (status, code, kind) in kinds {
            assert_eq!(Kind::of(&api(status, code, "m")), kind, "{status} {code}");
        }
        assert!(Kind::Server(503).is_transient() && Kind::Throttled.is_transient());
        assert!(!Kind::Server(501).is_transient() && !Kind::AccessDenied.is_transient());
        assert!(!Kind::Precondition.is_transient() && !Kind::Conflict.is_transient());
    }

    /// Only a 403 `AccessDenied` is a denial of keys that were taken: an
    /// answer that says the keys, the signature, the token or the clock were
    /// not taken is another refusal, and a missing bucket is not one.
    #[test]
    fn a_policy_denial_is_told_from_keys_not_accepted() {
        let kinds = [
            (403, "AccessDenied", Kind::AccessDenied),
            (
                403,
                "SignatureDoesNotMatch",
                Kind::NotAccepted(403, Some("SignatureDoesNotMatch")),
            ),
            (
                403,
                "InvalidAccessKeyId",
                Kind::NotAccepted(403, Some("InvalidAccessKeyId")),
            ),
            (
                403,
                "RequestTimeTooSkewed",
                Kind::NotAccepted(403, Some("RequestTimeTooSkewed")),
            ),
            (
                403,
                "ExpiredToken",
                Kind::NotAccepted(403, Some("ExpiredToken")),
            ),
            (400, "ExpiredToken", Kind::Status(400, Some("ExpiredToken"))),
            (403, "Unknown", Kind::NotAccepted(403, None)),
            (
                401,
                "AccessDenied",
                Kind::NotAccepted(401, Some("AccessDenied")),
            ),
            (
                200,
                "AccessDenied",
                Kind::NotAccepted(200, Some("AccessDenied")),
            ),
            (404, "NoSuchBucket", Kind::NoSuchBucket),
            (404, "NoSuchKey", Kind::NotFound),
        ];
        for (status, code, kind) in kinds {
            assert_eq!(
                Kind::of_denial(&api(status, code, "m")),
                kind,
                "{status} {code}"
            );
        }
        assert!(!Kind::NotAccepted(403, None).refuses_keys());
    }

    #[test]
    fn only_a_connect_timeout_is_unreachable() {
        for (phase, kind) in [("connect", Kind::Unreachable), ("response", Kind::Timeout)] {
            let err = ClientError::ResponseTimeout {
                endpoint: "127.0.0.1:1".to_string(),
                phase,
            };
            assert_eq!(Kind::of(&err), kind);
        }
    }

    #[test]
    fn a_request_builder_error_is_local() -> anyhow::Result<()> {
        let Err(err) = reqwest::Client::new().get("not an absolute URL").build() else {
            anyhow::bail!("an invalid URL gave a request");
        };
        assert!(err.is_builder());
        assert_eq!(Kind::of(&ClientError::Http(err)), Kind::Local);
        Ok(())
    }

    #[test]
    fn an_error_shows_no_text_of_the_answer() {
        let secret = "SECRET-sentinel";
        let err = S3Error {
            op: Op::Get,
            destination: "s3://host/bucket".to_string(),
            object: "the destination marker".to_string(),
            kind: Kind::of(&api(403, secret, secret)),
            clock_skew: None,
            clock_refused: false,
        };
        for shown in [format!("{err}"), format!("{err:#}"), format!("{err:?}")] {
            assert!(!shown.contains("SECRET"), "{shown}");
        }
        let unknown = Kind::of(&api(400, secret, secret));
        assert!(!format!("{unknown} {unknown:?}").contains("SECRET"));
    }
}
