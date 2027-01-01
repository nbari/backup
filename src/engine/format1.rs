//! Destination admission, publication and authenticated reading.

mod admission;
pub(crate) use admission::WriterBlocked;
pub use admission::{Destination, ExactSelection, HeadSelection, SelectionNotice, select_exact};

mod publication;
pub(super) mod stage;
#[cfg(test)]
pub(crate) use publication::with_stop;
pub(crate) use publication::{FenceError, GONE_OR_REPLACED, admit};
pub use publication::{PublicationReport, PublicationStatus, Publish};
mod runtime;
pub(crate) use runtime::{image_directory, publish, publish_beside, resume};

mod read;
#[cfg(test)]
pub(crate) use read::WRITTEN_AS;
pub(super) use read::manifest_path;
pub use read::{CatalogImages, OpenCatalog, ReadCredential};

#[cfg(test)]
mod tests;
