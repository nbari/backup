//! The single Zstandard frame shared by chunks and padded objects.

use std::io;

use zstd::zstd_safe::{get_dict_id_from_frame, get_frame_content_size};

use crate::utils::sealing::WINDOW_LOG_MAX;

use super::sealed_stream::invalid;

pub(super) const LEVEL: i32 = 3;
pub(super) const HEADER_MAX: usize = 18;

pub(super) fn check_header(header: &[u8], limit: u64) -> io::Result<()> {
    let Some((&descriptor, rest)) = header
        .strip_prefix(&[0x28, 0xb5, 0x2f, 0xfd])
        .and_then(<[u8]>::split_first)
    else {
        return Err(invalid("expected one zstd frame"));
    };
    let content =
        get_frame_content_size(header).map_err(|_| invalid("invalid zstd frame header"))?;
    if descriptor & 0x08 != 0 || get_dict_id_from_frame(header).is_some() {
        return Err(invalid("invalid zstd frame descriptor or dictionary ID"));
    }
    let window = if descriptor & 0x20 == 0 {
        let &byte = rest.first().ok_or_else(|| invalid("missing zstd window"))?;
        let base = 1u64 << (10 + (byte >> 3));
        base + base / 8 * u64::from(byte & 7)
    } else {
        content.ok_or_else(|| invalid("missing zstd single-segment size"))?
    };
    if window > 1 << WINDOW_LOG_MAX || content.is_some_and(|size| size > limit) {
        return Err(invalid("zstd window or content exceeds its limit"));
    }
    Ok(())
}
