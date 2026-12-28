//! The client of an S3 target: its host looked up in s3m's `config.yml`, the
//! endpoint checked, and the client made strict about what success is.
//!
//! What goes wrong is said in fixed words: the config file's text can carry
//! keys, so an error of the config reader is never shown, only its kind, the
//! routine file's path and the host's label (a target's host is checked, so its label
//! is safe to show).

use super::target::S3Target;
use crate::utils::format::escaped_path;
use anyhow::{Result as AnyResult, anyhow, ensure};
use s3m_core::{
    config::Config,
    s3::{Credentials, Region, S3},
};
use secrecy::ExposeSecret;
use std::{
    fmt, io,
    net::IpAddr,
    path::{Path, PathBuf},
};
use url::{Host, Url};

/// Why the client of a target cannot be made.
#[derive(Debug)]
pub enum OpenError {
    /// The config file cannot be read.
    Unreadable(PathBuf, io::ErrorKind),
    /// The config file is not one s3m reads.
    Invalid(PathBuf),
    /// The host is not in the config file.
    NoHost(PathBuf, String),
    /// The host has no access key or secret key, in the file or the
    /// environment.
    NoKeys(String),
    /// The host has neither an endpoint nor a region.
    NoEndpoint(String),
    /// The endpoint is not one backup sends to: what is wrong with it.
    Endpoint(String, &'static str),
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable(path, io::ErrorKind::NotFound) => write!(
                f,
                "s3m's config file is missing: create {} with the host, then rerun the command",
                escaped_path(path)
            ),
            Self::Unreadable(path, kind) => {
                write!(f, "cannot read s3m's config {}: {kind}", escaped_path(path))
            }
            Self::Invalid(path) => write!(
                f,
                "{} is not a valid s3m config: run s3m with this host to see where",
                escaped_path(path)
            ),
            Self::NoHost(path, host) => {
                write!(
                    f,
                    "host {host} is not in s3m's config: add it to {} and rerun the command",
                    escaped_path(path)
                )
            }
            Self::NoKeys(host) => write!(
                f,
                "host {host} has no access key or secret key: set them in s3m's config, or \
                 AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY"
            ),
            Self::NoEndpoint(host) => {
                write!(
                    f,
                    "host {host} has neither an endpoint nor a region in s3m's config"
                )
            }
            Self::Endpoint(host, why) => write!(f, "the endpoint of host {host} {why}"),
        }
    }
}

impl std::error::Error for OpenError {}

/// s3m's config file: `config.yml` in s3m's directory (`S3M_HOME`, otherwise
/// `~/.config/s3m`).
#[cfg(not(test))]
#[must_use]
pub fn config_file() -> PathBuf {
    s3m_core::config::config_dir().join("config.yml")
}

/// In tests, never the config of the machine: one of the tests' own, which
/// names the host `mock`, a bucket on loopback that every test can reach
/// ([`super::mock::shared`]).
#[cfg(test)]
#[must_use]
pub fn config_file() -> PathBuf {
    super::mock::shared().1.clone()
}

/// The client of `target`, with the host's endpoint, region and keys from
/// the config file `config`.
///
/// # Errors
/// Returns an [`OpenError`].
pub fn client(target: &S3Target, config: &Path) -> Result<S3, OpenError> {
    configured(target, config).map(|(client, _)| client)
}

fn configured(target: &S3Target, config: &Path) -> Result<(S3, Credentials), OpenError> {
    let host = target.host();
    let config_read = read_config(config)?;
    let entry = config_read
        .get_host(host)
        .map_err(|_| OpenError::NoHost(config.to_path_buf(), host.to_owned()))?;
    let credentials = entry
        .presign_credentials(host)
        .map_err(|_| OpenError::NoKeys(host.to_owned()))?;
    let region = entry
        .get_region()
        .map_err(|_| OpenError::NoEndpoint(host.to_owned()))?;
    Ok((with(target, &credentials, &region)?, credentials))
}

fn read_config(config: &Path) -> Result<Config, OpenError> {
    std::fs::File::open(config)
        .map_err(|err| OpenError::Unreadable(config.to_path_buf(), err.kind()))?;
    Config::new(config).map_err(|_| OpenError::Invalid(config.to_path_buf()))
}

pub(super) fn prune_clients(
    target: &S3Target,
    routine: &Path,
    admin: Option<&Path>,
) -> AnyResult<(S3, Option<S3>, [u8; 32])> {
    let host = target.host();
    let (client, routine_keys) = configured(target, routine).map_err(|err| match err {
        OpenError::NoKeys(host) => anyhow!(
            "host {host} has no access key or secret key: set both in s3m's routine config.yml"
        ),
        other => other.into(),
    })?;
    // Identify the signer of a prune receipt without persisting the key ID.
    let signer = |keys: &Credentials| *blake3::hash(keys.aws_access_key_id().as_bytes()).as_bytes();
    let Some(admin) = admin else {
        return Ok((client, None, signer(&routine_keys)));
    };
    let admin_file = read_private_config(admin)?;
    let admin_entry = admin_file
        .get_host(host)
        .map_err(|_| anyhow!("host {host} is not in the S3 admin config"))?;

    // Credentials::new reads AWS overrides. Check the effective values until
    // s3m-core offers a constructor that takes explicit keys.
    let admin_keys = Credentials::new(&admin_entry.access_key, &admin_entry.secret_key);
    ensure!(
        !admin_entry.access_key.is_empty()
            && !admin_entry.secret_key.expose_secret().is_empty()
            && admin_keys.aws_access_key_id() == admin_entry.access_key
            && admin_keys.aws_secret_access_key() == admin_entry.secret_key.expose_secret(),
        "the effective S3 admin credentials differ from the private config or are empty"
    );
    ensure!(
        admin_keys.aws_access_key_id() != routine_keys.aws_access_key_id(),
        "the S3 admin access key ID must differ from the routine access key ID"
    );
    let region = admin_entry.get_region().map_err(|_| {
        anyhow!("host {host} has neither an endpoint nor a region in the S3 admin config")
    })?;
    Ok((
        client,
        Some(with(target, &admin_keys, &region)?),
        signer(&admin_keys),
    ))
}

fn read_private_config(path: &Path) -> AnyResult<Config> {
    use rustix::fs::{Mode, OFlags, open};
    use std::os::unix::fs::MetadataExt;
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|err| {
        anyhow!(
            "cannot read the S3 admin config: {}",
            io::Error::from(err).kind()
        )
    })?;
    let file = std::fs::File::from(fd);
    let meta = file
        .metadata()
        .map_err(|err| anyhow!("cannot inspect the S3 admin config: {}", err.kind()))?;
    ensure!(
        meta.is_file() && meta.mode().trailing_zeros() >= 6,
        "the S3 admin config must be a private regular file"
    );
    let options = serde_saphyr::options! { with_snippet: false };
    serde_saphyr::from_reader_with_options(file, options)
        .map_err(|_| anyhow!("the S3 admin config is invalid"))
}

/// The client of `target` with these keys and this region: the endpoint is
/// checked, and success is what S3 documents (`strict_status`). A plain http
/// endpoint is taken only at a loopback address, and then without a proxy.
///
/// # Errors
/// Returns [`OpenError::Endpoint`].
pub fn with(
    target: &S3Target,
    credentials: &Credentials,
    region: &Region,
) -> Result<S3, OpenError> {
    let refused = |why| OpenError::Endpoint(target.host().to_string(), why);
    // A scheme that is not exactly one of these two would be taken for a
    // host (`ftp://x` is read as `https://ftp://x`): refused as it is given.
    let given = region.endpoint();
    if given.contains("://") && !given.starts_with("https://") && !given.starts_with("http://") {
        return Err(refused("is neither https nor http"));
    }
    let s3 = S3::new(
        credentials,
        region,
        Some(target.bucket().to_string()),
        false,
    )
    .strict_status();
    let url = s3.endpoint().map_err(|_| refused("is not a URL"))?;
    match direct(&url) {
        Ok(true) => Ok(s3.without_proxy()),
        Ok(false) => Ok(s3),
        Err(why) => Err(refused(why)),
    }
}

/// Whether the endpoint `url` is reached directly (plain http at a loopback
/// address), or why it is refused.
fn direct(url: &Url) -> Result<bool, &'static str> {
    if !url.username().is_empty() || url.password().is_some() {
        return Err("has a user or a password in it");
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("has a query or a fragment");
    }
    match url.scheme() {
        "https" => Ok(false),
        "http" if loopback(url) => Ok(true),
        "http" => Err(
            "is plain http: only https is taken, and plain http only at a loopback address \
             (127.0.0.1, ::1)",
        ),
        _ => Err("is neither https nor http"),
    }
}

/// Whether `url` names a loopback address literally: the name `localhost`
/// could resolve elsewhere.
fn loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(ip)) => IpAddr::V4(ip).is_loopback(),
        Some(Host::Ipv6(ip)) => IpAddr::V6(ip).is_loopback(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;
    use secrecy::SecretString;

    fn target() -> Result<S3Target> {
        Ok(S3Target::parse("s3://store/bucket/p")?)
    }

    fn open(endpoint: &str) -> Result<S3, OpenError> {
        let credentials = Credentials::new("AKIA", &SecretString::new("s".into()));
        with(
            &target().map_err(|_| OpenError::NoEndpoint(String::new()))?,
            &credentials,
            &Region::custom("r", endpoint),
        )
    }

    #[test]
    fn https_is_taken_and_plain_http_only_at_a_loopback_address() {
        for endpoint in [
            "https://s3.example.com",
            "s3.example.com",
            "https://127.0.0.1:9000",
            "http://127.0.0.1:9000",
            "http://127.1.2.3",
            "http://[::1]:9000",
        ] {
            assert!(open(endpoint).is_ok(), "{endpoint}");
        }
        for endpoint in [
            "http://localhost:9000",
            "http://10.0.0.1",
            "http://s3.example.com",
            "https://user:SECRET@s3.example.com",
            "https://s3.example.com/?SECRET=1",
            "https://s3.example.com/#SECRET",
            "ftp://s3.example.com",
            "HTTPS://s3.example.com",
            "HTTP://127.0.0.1",
        ] {
            let refused = open(endpoint).err().map(|err| err.to_string());
            assert!(
                refused.as_ref().is_some_and(|err| !err.contains("SECRET")),
                "{endpoint}: {refused:?}"
            );
        }
    }

    #[test]
    fn a_config_that_cannot_be_used_is_told_without_its_text() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let target = target()?;
        let file = dir.path().join("config.yml");
        let refused = |file: &Path| match client(&target, file) {
            Err(err) => err.to_string(),
            Ok(_) => "taken".to_string(),
        };

        let missing = refused(&file);
        assert!(
            missing.starts_with("s3m's config file is missing: create ")
                && missing.contains("with the host, then rerun the command"),
            "{missing}"
        );
        std::fs::write(&file, "hosts: [SECRET: {")?;
        let invalid = refused(&file);
        assert!(invalid.contains("is not a valid s3m config"), "{invalid}");
        std::fs::write(
            &file,
            "hosts:\n  other:\n    endpoint: x\n    access_key: SECRET\n",
        )?;
        let no_host = refused(&file);
        assert!(
            no_host.starts_with("host store is not in s3m's config: add it to ")
                && no_host.contains("and rerun the command"),
            "{no_host}"
        );
        std::fs::write(
            &file,
            "hosts:\n  store:\n    endpoint: http://10.0.0.1\n    access_key: SECRET\n    \
             secret_key: SECRET\n",
        )?;
        let endpoint = refused(&file);
        assert!(
            endpoint.starts_with("the endpoint of host store is plain http"),
            "{endpoint}"
        );
        for shown in [&invalid, &no_host, &endpoint] {
            assert!(!shown.contains("SECRET"), "{shown}");
        }
        Ok(())
    }
}
