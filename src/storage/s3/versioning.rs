//! The delete proof a bucket needs. A missing status is evidence for a
//! key-only delete only in a valid, empty versioning configuration.

use super::{
    S3Store,
    delete::prune_error,
    error::{Kind, Op, S3Error},
    protection::Lock,
};
use crate::storage::retention::Retention;
use anyhow::{Context, Result, bail, ensure};
use s3m_core::s3::{
    actions::GetBucketVersioning,
    responses::{MfaDelete, VersioningConfiguration, VersioningStatus},
};

#[derive(Debug, Eq, PartialEq)]
pub(super) enum DeleteMode {
    KeyOnly,
    Versioned,
}

#[cfg(test)]
mod tests;

impl S3Store {
    pub(super) async fn versioning(&self) -> Result<VersioningConfiguration, S3Error> {
        let request = GetBucketVersioning::new();
        // The client uses strict status. This action also checks the entire
        // XML document, including unknown, empty and repeated fields.
        self.retrying(
            Op::Get,
            &"bucket versioning (s3:GetBucketVersioning)",
            || async {
                request
                    .request(self.s3())
                    .await
                    .map_err(|err| prune_error(&err))
            },
        )
        .await
    }

    pub(crate) async fn check_prune_bucket(&self, retention: Option<Retention>) -> Result<()> {
        if self.prunes_r2() {
            ensure!(
                retention.is_none(),
                "R2 does not support the recorded retention"
            );
            return self.check_r2_capabilities().await;
        }
        let locked = if let Some(setting) = retention {
            // A confirmed explicit setting requires Object Lock on. Keep
            // the same policy checks and key-specific advice as a writer.
            self.clone()
                .with_write_settings(Some(setting))
                .await
                .context(
                    "cannot confirm the recorded retention: restore the Object Lock \
                     configuration for backups, or use --clear-s3-retention if the unlocked \
                     bucket is intentional",
                )?;
            true
        } else {
            matches!(self.prune_lock().await?, Lock::On(_))
        };
        let lock = if locked { "enabled" } else { "off" };
        let config = self
            .versioning()
            .await
            .with_context(|| format!("Object Lock is {lock}; cannot confirm bucket versioning"))?;
        let mfa = match config.mfa_delete {
            None => "absent",
            Some(MfaDelete::Disabled) => "disabled",
            Some(MfaDelete::Enabled) => "enabled",
        };
        match delete_mode(config, locked) {
            Ok(DeleteMode::KeyOnly) => Ok(()),
            // Enable only together with the head gate, durable canary and
            // version-qualified dispatch and resume. Never fall back.
            Ok(DeleteMode::Versioned) => bail!(
                "versioning is enabled, MFA Delete is {mfa}, Object Lock is {lock}. \
                 Versioned prune is not supported yet"
            ),
            Err(reason) => bail!("{reason} (MFA Delete is {mfa}, Object Lock is {lock})"),
        }
    }
}

pub(super) fn delete_mode(
    config: VersioningConfiguration,
    locked: bool,
) -> Result<DeleteMode, Kind> {
    match (config.status, config.mfa_delete) {
        (None, Some(_)) => Err(Kind::Protocol("MFA Delete without a versioning status")),
        (None, None) if locked => Err(Kind::Protocol(
            "Object Lock is enabled but versioning was never set",
        )),
        (None, None) => Ok(DeleteMode::KeyOnly),
        (Some(VersioningStatus::Suspended), _) => {
            Err(Kind::Protocol("S3 bucket versioning is suspended"))
        }
        (Some(VersioningStatus::Enabled), Some(MfaDelete::Enabled)) => {
            Err(Kind::Protocol("MFA Delete enabled on a versioned bucket"))
        }
        (Some(VersioningStatus::Enabled), None | Some(MfaDelete::Disabled)) => {
            Ok(DeleteMode::Versioned)
        }
    }
}
