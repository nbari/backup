//! Stream a source file into chunks and spool its manifest.

pub(crate) mod chunks;

use crate::storage::spool::Scratch;
use x25519_dalek::PublicKey;

#[derive(Clone)]
pub(crate) struct Sealing {
    pub public_key: PublicKey,
    pub naming_key: super::run::NamingKey,
    pub scratch: Scratch,
}
