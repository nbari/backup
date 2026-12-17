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

/// Check names, nesting and element-only content before deserialization can
/// skip fields or text. The root and the named containers hold only elements.
pub(super) fn check_xml(
    xml: &[u8],
    root: &str,
    containers: &[&str],
    mut allows: impl FnMut(&str, &str) -> bool,
) -> Result<(), Kind> {
    let invalid = Kind::Protocol("an invalid S3 proof response");
    let mut reader = Reader::from_reader(xml);
    let mut parents: Vec<(BytesStart<'_>, bool)> = Vec::new();
    let mut seen_root = false;
    loop {
        let event = reader.read_event().map_err(|_| invalid)?;
        let element_only = parents.last().is_none_or(|(_, element_only)| *element_only);
        match event {
            Event::Start(ref tag) | Event::Empty(ref tag) => {
                let name = tag.local_name();
                if let Some((parent, _)) = parents.last() {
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
                let element_only = parents.is_empty() || containers.contains(&name.as_ref());
                if let Event::Start(tag) = event {
                    parents.push((tag, element_only));
                }
            }
            Event::End(_) => {
                parents.pop().ok_or(invalid)?;
            }
            Event::Text(text) if element_only => {
                if !text.as_ref().chars().all(xml_whitespace) {
                    return Err(invalid);
                }
            }
            Event::CData(text) if element_only => {
                if parents.is_empty() || !text.as_ref().chars().all(xml_whitespace) {
                    return Err(invalid);
                }
            }
            Event::GeneralRef(reference) if element_only => {
                if parents.is_empty()
                    || !reference
                        .resolve_char_ref()
                        .map_err(|_| invalid)?
                        .is_some_and(xml_whitespace)
                {
                    return Err(invalid);
                }
            }
            Event::Eof if seen_root && parents.is_empty() => return Ok(()),
            Event::DocType(_) | Event::Eof => return Err(invalid),
            _ => {}
        }
    }
}

fn xml_whitespace(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\r' | '\n')
}

pub(super) fn object_metadata_field(parent: &str, name: &str) -> bool {
    matches!(
        (parent, name),
        ("Owner", "ID" | "DisplayName")
            | ("RestoreStatus", "IsRestoreInProgress" | "RestoreExpiryDate")
    )
}

#[cfg(test)]
pub(super) fn mixed_content(xml: &str, container: &str) -> [String; 3] {
    [
        "InternalError",
        "&lt;Error&gt;&lt;Code&gt;InternalError&lt;/Code&gt;&lt;/Error&gt;",
        "<![CDATA[<Error><Code>InternalError</Code></Error>]]>",
    ]
    .map(|text| xml.replace(&format!("</{container}>"), &format!("{text}</{container}>")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s3_xml_proof_allows_whitespace_in_containers_and_text_in_scalars() {
        let xml = b"<Result> \n<Container><![CDATA[ \t]]>&#x20;\n\
                    <Value>text &amp; <![CDATA[<literal>]]></Value></Container>\n</Result>";
        assert!(
            check_xml(xml, "Result", &["Container"], |parent, name| {
                matches!(
                    (parent, name),
                    ("Result", "Container") | ("Container", "Value")
                )
            })
            .is_ok()
        );
    }
}
