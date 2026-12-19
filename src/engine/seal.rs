//! Stream a source file into chunks and spool its manifest.

pub(crate) mod chunks;

use crate::storage::spool::Scratch;

#[derive(Clone)]
pub(crate) struct Sealing {
    pub naming_key: super::run::NamingKey,
    pub scratch: Scratch,
}
