//! Padmé length rounding shared by inner framing and packs.

use std::io;

use super::sealed_stream::invalid;

/// Round a length up to the format's Padmé boundary.
///
/// # Errors
/// Refuses a rounded length that cannot fit in a u64.
pub fn padme(length: u64) -> io::Result<u64> {
    if length <= 1 {
        return Ok(length);
    }
    let exponent = length.ilog2();
    let quantum = 1 << (exponent - (exponent.ilog2() + 1));
    length
        .checked_next_multiple_of(quantum)
        .ok_or_else(|| invalid("padded length overflows"))
}
