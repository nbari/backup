//! Format 1 destination admission and publication, beside the running CLI.

mod admission;
pub use admission::{Destination, ExactSelection, HeadSelection, SelectionNotice, select_exact};

mod publication;
pub(super) mod stage;
pub use publication::{PublicationReport, PublicationStatus, Publish};

mod read;
pub use read::{CatalogImages, OpenCatalog, ReadCredential};

#[cfg(test)]
mod tests;
