//! Read and check XML control responses before deserializing them.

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
use std::{ops::Range, time::Duration};

const LIMIT: usize = 32 << 20;
const TIMEOUT: Duration = Duration::from_mins(5);

impl S3Store {
    pub(super) async fn xml_response(
        &self,
        action: &impl Action,
        payload: Option<&str>,
        accept_not_found: bool,
    ) -> Result<(StatusCode, Vec<u8>), Error> {
        let also = if accept_not_found {
            StatusCode::NOT_FOUND
        } else {
            StatusCode::OK
        };
        self.control_response(action, payload, also).await
    }

    pub(super) async fn control_response(
        &self,
        action: &impl Action,
        payload: Option<&str>,
        also: StatusCode,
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
        let deleting = self.prunes_r2() && url.query_pairs().any(|(key, _)| key == "delete");
        let send = async {
            let response = match payload {
                Some(body) => {
                    request::upload(client, url, method, &headers, body.to_owned().into()).await?
                }
                None => request::request(client, url, method, &headers, None, None, None).await?,
            };
            let status = response.status();
            if status != StatusCode::OK && status != also {
                return Err(response_error(response).await);
            }
            self.check_marker(response.headers())
                .map_err(|kind| Error::Other(kind.to_string()))?;
            if deleting && response.headers().contains_key("x-amz-version-id") {
                return Err(Error::Other(Kind::VersionedDelete.to_string()));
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

pub(super) async fn read_body(mut response: reqwest::Response) -> Result<Vec<u8>, Error> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if chunk.len() > LIMIT - body.len() {
            return Err(Error::Other(
                "S3 XML response exceeds its size limit".into(),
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
    scan_xml(xml, root, false, |parent, name| {
        allows(parent, name).then_some(if containers.contains(&name) {
            Field::Container
        } else {
            Field::Scalar
        })
    })
    .map(|_| ())
}

#[derive(Clone, Copy)]
pub(super) enum Field {
    Container,
    Scalar,
    Cursor,
    Truncated,
    // Listing requests can receive empty placeholders for unrequested fields.
    Empty,
    // Provider metadata can be a scalar or contain elements.
    Metadata,
}

pub(super) const INVALID_LISTING: Kind = Kind::Protocol("an invalid S3 listing");

/// Check a listing before reading its entries. Remove empty extensions so
/// a deserializer that knows them from another request can ignore them too.
pub(super) fn check_listing(
    xml: &mut Vec<u8>,
    root: &str,
    fields: impl Fn(&str, &str) -> Field,
) -> Result<(), Kind> {
    let omitted = scan_xml(xml, root, true, |parent, name| Some(fields(parent, name)))?;
    if !omitted.is_empty() {
        omit_fields(xml, omitted);
    }
    Ok(())
}

fn omit_fields(xml: &mut Vec<u8>, omitted: Vec<Range<usize>>) {
    let mut read = 0;
    let mut write = 0;
    for field in omitted {
        xml.copy_within(read..field.start, write);
        write += field.start - read;
        read = field.end;
    }
    xml.copy_within(read.., write);
    xml.truncate(write + xml.len() - read);
}

struct Frame<'a> {
    tag: BytesStart<'a>,
    field: Field,
    has_child: bool,
    has_text: bool,
}

impl Frame<'_> {
    fn child(&mut self) -> bool {
        self.has_child = true;
        match self.field {
            Field::Container => true,
            Field::Metadata => !self.has_text,
            Field::Scalar | Field::Cursor | Field::Truncated | Field::Empty => false,
        }
    }

    fn text(&mut self, empty: bool, whitespace: bool) -> bool {
        self.has_text |= !whitespace;
        match self.field {
            Field::Container => whitespace,
            Field::Metadata => !self.has_child || whitespace,
            Field::Empty => empty,
            Field::Scalar | Field::Cursor | Field::Truncated => true,
        }
    }
}

fn scan_xml(
    xml: &[u8],
    root: &str,
    listing: bool,
    mut fields: impl FnMut(&str, &str) -> Option<Field>,
) -> Result<Vec<Range<usize>>, Kind> {
    let invalid = if listing {
        INVALID_LISTING
    } else {
        Kind::Protocol("an invalid S3 proof response")
    };
    let mut reader = Reader::from_reader(xml);
    let mut parents: Vec<Frame<'_>> = Vec::new();
    let mut seen_root = false;
    let mut next_cursor = false;
    let mut field_start = 0;
    let mut omitted = Vec::new();
    let mut truncation = None;
    loop {
        let before = reader.buffer_position();
        let event = reader.read_event().map_err(|_| invalid)?;
        match event {
            Event::Start(ref tag) | Event::Empty(ref tag) => {
                let name = tag.local_name();
                if listing && name.as_ref() == "Error" {
                    return Err(invalid);
                }
                let field = if let Some(parent) = parents.last_mut() {
                    if !parent.child() {
                        return Err(invalid);
                    }
                    match parent.field {
                        Field::Metadata => Field::Metadata,
                        _ => fields(parent.tag.local_name().as_ref(), name.as_ref())
                            .ok_or(invalid)?,
                    }
                } else {
                    if seen_root || name.as_ref() != root {
                        return Err(invalid);
                    }
                    seen_root = true;
                    Field::Container
                };
                for attr in tag.attributes() {
                    let attr = attr.map_err(|_| invalid)?;
                    if !matches!(field, Field::Metadata | Field::Empty)
                        && attr.key.as_ref() != "xmlns"
                        && !attr.key.as_ref().starts_with("xmlns:")
                    {
                        return Err(invalid);
                    }
                }
                if let Event::Start(tag) = event {
                    if matches!(field, Field::Truncated | Field::Empty) {
                        field_start = before;
                    }
                    parents.push(Frame {
                        tag,
                        field,
                        has_child: false,
                        has_text: false,
                    });
                } else if matches!(field, Field::Empty) {
                    omitted.push(byte_range(before, reader.buffer_position())?);
                }
            }
            Event::End(_) => {
                let parent = parents.pop().ok_or(invalid)?;
                match parent.field {
                    Field::Truncated => {
                        truncation = Some(byte_range(field_start, reader.buffer_position())?);
                    }
                    Field::Empty => {
                        omitted.push(byte_range(field_start, reader.buffer_position())?);
                    }
                    _ => {}
                }
            }
            Event::Text(_) | Event::CData(_) | Event::GeneralRef(_) => {
                if let Some(parent) = parents.last_mut() {
                    let (empty, whitespace) = character_data(&event).map_err(|()| invalid)?;
                    if !parent.text(empty, whitespace) {
                        return Err(invalid);
                    }
                    next_cursor |= matches!(parent.field, Field::Cursor) && !empty;
                } else if !matches!(event, Event::Text(ref text) if xml_whitespace(text.as_ref())) {
                    return Err(invalid);
                }
            }
            Event::Eof if seen_root && parents.is_empty() => {
                check_next_cursor(xml, next_cursor, truncation)?;
                return Ok(omitted);
            }
            Event::DocType(_) | Event::Eof => return Err(invalid),
            _ => {}
        }
    }
}

fn byte_range(start: u64, end: u64) -> Result<Range<usize>, Kind> {
    let start = usize::try_from(start).map_err(|_| INVALID_LISTING)?;
    let end = usize::try_from(end).map_err(|_| INVALID_LISTING)?;
    Ok(start..end)
}

// Read just the truncation flag when the raw page supplies a next cursor.
fn check_next_cursor(
    xml: &[u8],
    next_cursor: bool,
    truncation: Option<Range<usize>>,
) -> Result<(), Kind> {
    if !next_cursor {
        return Ok(());
    }
    let flag = truncation
        .and_then(|range| xml.get(range))
        .ok_or(INVALID_LISTING)?;
    if quick_xml::de::from_reader::<_, bool>(flag).map_err(|_| INVALID_LISTING)? {
        Ok(())
    } else {
        Err(Kind::Protocol("a last page of a listing with a way on"))
    }
}

fn character_data(event: &Event<'_>) -> Result<(bool, bool), ()> {
    let bytes = match event {
        Event::Text(text) => text.as_ref(),
        Event::CData(text) => text.as_ref(),
        Event::GeneralRef(reference) => {
            let whitespace = reference
                .resolve_char_ref()
                .map_err(|_| ())?
                .is_some_and(|ch| matches!(ch, ' ' | '\t' | '\r' | '\n'));
            return Ok((false, whitespace));
        }
        _ => return Err(()),
    };
    Ok((bytes.is_empty(), xml_whitespace(bytes)))
}

fn xml_whitespace(text: &str) -> bool {
    text.bytes()
        .all(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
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
