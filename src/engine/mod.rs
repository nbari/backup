pub(crate) mod capacity;
pub(crate) mod catalog_pages;
pub mod create;
pub(crate) mod destination;
pub mod edit;
pub mod export;
pub mod format1;
pub mod lock;
pub(crate) mod ownership;
// The run starts building packs in a later step.
pub(crate) mod pack;
pub(crate) mod progress;
pub mod prune;
pub(crate) mod publish;
pub mod published;
pub mod recipients;
pub mod recover;
pub mod restore;
#[cfg(test)]
mod rotation_tests;
pub mod run;
#[cfg(test)]
mod s3_tests;
mod scratch;
pub(crate) use scratch::{ROLLBACK_PREFIX, rollback_remnants};
pub(crate) mod seal;
pub mod show;
pub mod status;
#[cfg(test)]
pub(crate) mod testing;
pub mod verify;
pub mod view;
pub(crate) mod walk;
pub mod wkey;
pub(crate) mod write;

/// Why an entry directly in the configuration directory is reserved.
fn reserved_work_name(name: &[u8]) -> Option<&'static str> {
    if name.starts_with(format1::stage::PREFIX.as_bytes()) {
        Some("Private catalog publication left out")
    } else if scratch::is_scratch_name(name) {
        Some("Scratch left out")
    } else if name
        .strip_prefix(b".")
        .and_then(|name| name.strip_suffix(b".publish"))
        .is_some_and(|name| !name.is_empty())
    {
        Some("Catalog being published left out")
    } else if name
        .strip_prefix(b".")
        .and_then(|name| {
            name.strip_suffix(capacity::SHORTAGE_SUFFIX.as_bytes())
                .or_else(|| name.strip_suffix(b".growth"))
        })
        .is_some_and(|name| !name.is_empty())
    {
        Some("Destination capacity receipt left out")
    } else if name.starts_with(lock::READER_STAGE.as_bytes())
        || name
            .strip_suffix(b".read")
            .is_some_and(|name| !name.is_empty())
    {
        Some("Catalog reader lock left out")
    } else if name.starts_with(crate::db::sqlite::pack_reads::QUARANTINE_PREFIX.as_bytes())
        || name
            .strip_suffix(b".reads")
            .is_some_and(|name| !name.is_empty())
    {
        Some("Pack read journal left out")
    } else if name
        .windows(b".db.format-".len())
        .skip(1)
        .any(|part| part == b".db.format-")
    {
        // An old copy still holds private paths if the configuration is scanned.
        Some("Old catalog copy left out")
    } else {
        None
    }
}
