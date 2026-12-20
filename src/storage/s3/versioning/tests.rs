use super::*;
use crate::storage::s3::{mock::Reply, tests::store};

#[tokio::test]
async fn only_an_empty_configuration_allows_key_only_deletion() -> Result<()> {
    use DeleteMode::{KeyOnly, Versioned};
    use Kind::{AccessDenied, Protocol, Unsupported};

    let (mock, s3) = store().await?;
    let xml = |fields: &str| {
        Reply::new(200).body(format!(
            "<VersioningConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
             {fields}</VersioningConfiguration>"
        ))
    };
    let enabled = "<Status>Enabled</Status>";
    let suspended = "<Status>Suspended</Status>";
    let disabled = "<MfaDelete>Disabled</MfaDelete>";
    let mfa = "<MfaDelete>Enabled</MfaDelete>";
    let missing = Protocol("MFA Delete without a versioning status");
    let paused = Protocol("S3 bucket versioning is suspended");
    for (answer, locked, expected) in [
        (xml(" \n"), false, Ok(KeyOnly)),
        (
            xml(" \n"),
            true,
            Err(Protocol(
                "Object Lock is enabled but versioning was never set",
            )),
        ),
        (xml(enabled), false, Ok(Versioned)),
        (xml(enabled), true, Ok(Versioned)),
        (xml(&format!("{disabled}{enabled}")), false, Ok(Versioned)),
        (
            xml(&format!("{enabled}{mfa}")),
            false,
            Err(Protocol("MFA Delete enabled on a versioned bucket")),
        ),
        (xml(disabled), false, Err(missing)),
        (xml(mfa), false, Err(missing)),
        (xml(suspended), false, Err(paused)),
        (xml(suspended), true, Err(paused)),
        (Reply::error(501, "NotImplemented"), false, Err(Unsupported)),
        (Reply::error(403, "AccessDenied"), false, Err(AccessDenied)),
    ] {
        let reply = answer.clone();
        mock.hook(move |request, _| {
            request
                .query
                .contains_key("versioning")
                .then(|| reply.clone().into())
        });
        let result = s3
            .versioning()
            .await
            .map_err(|err| err.kind)
            .and_then(|config| delete_mode(config, locked));
        assert_eq!(result, expected, "{answer:?}, locked={locked}");
    }
    Ok(())
}

#[tokio::test]
async fn an_unrecognized_answer_is_never_an_empty_configuration() -> Result<()> {
    let (mock, s3) = store().await?;
    for (status, body) in [
        (202, "<VersioningConfiguration/>"),
        (206, "<VersioningConfiguration/>"),
        (200, ""),
        (200, "<VersioningConfiguration>"),
        (200, "<VersioningConfiguration/><Error/>"),
        (
            200,
            "<VersioningConfiguration>error</VersioningConfiguration>",
        ),
        (
            200,
            "<VersioningConfiguration><Status/></VersioningConfiguration>",
        ),
        (
            200,
            "<VersioningConfiguration><Status>Disabled</Status></VersioningConfiguration>",
        ),
        (
            200,
            "<VersioningConfiguration><MfaDelete>Unknown</MfaDelete></VersioningConfiguration>",
        ),
        (
            200,
            "<VersioningConfiguration><Status>Enabled</Status><Status>Suspended</Status></VersioningConfiguration>",
        ),
        (
            200,
            "<VersioningConfiguration><MfaDelete>Enabled</MfaDelete><MfaDelete>Disabled</MfaDelete></VersioningConfiguration>",
        ),
        (
            200,
            "<VersioningConfiguration><Error/></VersioningConfiguration>",
        ),
    ] {
        mock.hook(move |request, _| {
            request
                .query
                .contains_key("versioning")
                .then(|| Reply::new(status).body(body).into())
        });
        assert!(s3.versioning().await.is_err(), "{status} {body}");
    }
    Ok(())
}
