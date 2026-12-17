//! Read the control responses whose proof needs fields s3m does not expose.

use super::{S3Store, error::Kind};
use quick_xml::{
    Reader,
    events::{BytesStart, Event},
};
use reqwest::StatusCode;
use s3m_core::s3::{
    actions::{Action, response_error},
    error::Error,
    request, tools,
};
use std::time::Duration;

const LIMIT: usize = 32 << 20;
const TIMEOUT: Duration = Duration::from_mins(5);

impl S3Store {
    pub(super) async fn proof_response(
        &self,
        action: &impl Action,
        payload: Option<&str>,
        accept_not_found: bool,
    ) -> Result<(StatusCode, Vec<u8>), Error> {
        let body = payload.unwrap_or_default();
        let sum = payload.map(|body| md5::compute(body.as_bytes()));
        let (url, headers) = action.sign(
            self.s3(),
            tools::sha256_digest(body).as_ref(),
            sum.as_ref().map(|sum| sum.as_ref()),
            payload.map(str::len),
        )?;
        let client = self.s3().client();
        let method = action.http_method()?;
        let send = async {
            let response = match payload {
                Some(body) => {
                    request::upload(client, url, method, &headers, body.to_owned().into()).await?
                }
                None => request::request(client, url, method, &headers, None, None, None).await?,
            };
            let status = response.status();
            if status != StatusCode::OK && !(accept_not_found && status == StatusCode::NOT_FOUND) {
                return Err(response_error(response).await);
            }
            Ok((status, read_body(response).await?))
        };
        tokio::time::timeout(TIMEOUT, send)
            .await
            .map_err(|_| Error::ResponseTimeout {
                phase: "response",
                endpoint: self.label().to_owned(),
            })?
    }
}

async fn read_body(mut response: reqwest::Response) -> Result<Vec<u8>, Error> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if chunk.len() > LIMIT - body.len() {
            return Err(Error::Other(
                "S3 proof response exceeds its size limit".into(),
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Check element names and their nesting before deserialization can skip fields.
pub(super) fn check_xml(
    xml: &[u8],
    root: &str,
    mut allows: impl FnMut(&str, &str) -> bool,
) -> Result<(), Kind> {
    let invalid = Kind::Protocol("an invalid S3 proof response");
    let mut reader = Reader::from_reader(xml);
    let mut parents: Vec<BytesStart<'_>> = Vec::new();
    let mut seen_root = false;
    loop {
        let event = reader.read_event().map_err(|_| invalid)?;
        match event {
            Event::Start(ref tag) | Event::Empty(ref tag) => {
                let name = tag.local_name();
                if let Some(parent) = parents.last() {
                    if !allows(parent.local_name().as_ref(), name.as_ref()) {
                        return Err(invalid);
                    }
                } else {
                    if seen_root || name.as_ref() != root {
                        return Err(invalid);
                    }
                    seen_root = true;
                }
                for attr in tag.attributes() {
                    let attr = attr.map_err(|_| invalid)?;
                    if attr.key.as_ref() != "xmlns" && !attr.key.as_ref().starts_with("xmlns:") {
                        return Err(invalid);
                    }
                }
                if let Event::Start(tag) = event {
                    parents.push(tag);
                }
            }
            Event::End(_) => {
                parents.pop().ok_or(invalid)?;
            }
            Event::Text(text) if parents.is_empty() => {
                if !text.as_ref().trim().is_empty() {
                    return Err(invalid);
                }
            }
            Event::CData(_) | Event::GeneralRef(_) if parents.is_empty() => return Err(invalid),
            Event::Eof if seen_root && parents.is_empty() => return Ok(()),
            Event::DocType(_) | Event::Eof => return Err(invalid),
            _ => {}
        }
    }
}

pub(super) fn object_metadata_field(parent: &str, name: &str) -> bool {
    matches!(
        (parent, name),
        ("Owner", "ID" | "DisplayName")
            | ("RestoreStatus", "IsRestoreInProgress" | "RestoreExpiryDate")
    )
}
