//! The fixed-width destination marker.

use super::{
    Error, Result, bytes, field,
    sign::{BackupId, FounderIdentity},
    tree::DestinationId,
};

pub const MARKER_LEN: usize = 3227;
pub const MARKER_NAME: &str = "destination";
const MAGIC: &[u8; 8] = b"backupd\0";
const FORMAT: u8 = 2;
const SUITES: [u8; 2] = [1, 1];

/// A destination ID and the public identity pinned to it. The marker does
/// not authenticate the destination ID. A verified head binds that field.
pub struct Marker {
    destination: DestinationId,
    identity: FounderIdentity,
}

impl Marker {
    /// For disk space sampling only. No authority without the pinned ID.
    pub(crate) fn sampled_destination(input: &[u8]) -> Result<DestinationId> {
        Self::fields(input).map(|(destination, _, _)| destination)
    }

    #[must_use]
    pub fn new(destination: DestinationId, identity: FounderIdentity) -> Self {
        Self {
            destination,
            identity,
        }
    }

    /// # Errors
    /// Refuses the wrong length, magic, format, suites or pinned identity.
    pub fn parse(input: &[u8], pinned: &BackupId) -> Result<Self> {
        let (destination, signing, recipient) = Self::fields(input)?;
        Ok(Self::new(
            destination,
            FounderIdentity::parse(pinned, signing, recipient)?,
        ))
    }

    pub(crate) fn fallback(input: &[u8], founder: &super::tree::FounderRoot) -> Result<Self> {
        let (destination, signing, recipient) = Self::fields(input)?;
        let identity = FounderIdentity::from_marker_keys(signing, recipient)?;
        if !identity.matches_words(founder)? {
            return Err(Error::Binding);
        }
        Ok(Self::new(destination, identity))
    }

    fn fields(input: &[u8]) -> Result<(DestinationId, &[u8; 1984], &[u8; 1216])> {
        let input: &[u8; MARKER_LEN] = bytes(input)?;
        if field::<8>(input, 0)? != MAGIC {
            return Err(Error::Wire("invalid destination marker magic"));
        }
        if *field::<1>(input, 8)? != [FORMAT] {
            return Err(Error::Wire("The destination marker format is unsupported."));
        }
        if *field::<2>(input, 9)? != SUITES {
            return Err(Error::Wire("The destination marker suite is unsupported."));
        }
        Ok((
            DestinationId::parse(field::<16>(input, 11)?)?,
            field(input, 27)?,
            field(input, 2011)?,
        ))
    }

    #[must_use]
    pub fn encode(&self) -> [u8; MARKER_LEN] {
        let mut input = [0; MARKER_LEN];
        let (header, keys) = input.split_at_mut(27);
        let (magic, rest) = header.split_at_mut(8);
        let (format, destination) = rest.split_at_mut(3);
        let (signing, recipient) = keys.split_at_mut(1984);
        magic.copy_from_slice(MAGIC);
        let [signature, kem] = SUITES;
        format.copy_from_slice(&[FORMAT, signature, kem]);
        destination.copy_from_slice(self.destination.as_bytes());
        signing.copy_from_slice(self.identity.signing_key().as_bytes());
        recipient.copy_from_slice(self.identity.recipient_key().as_bytes());
        input
    }

    #[must_use]
    pub fn destination(&self) -> &DestinationId {
        &self.destination
    }

    #[must_use]
    pub fn identity(&self) -> &FounderIdentity {
        &self.identity
    }
}
