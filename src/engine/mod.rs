// Paged publication starts using these codecs in a later step.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod catalog_pages;
pub mod create;
pub(crate) mod destination;
pub mod edit;
pub mod lock;
// The run starts building packs in a later step.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod pack;
pub(crate) mod publish;
pub mod published;
pub mod recover;
pub mod restore;
pub mod run;
#[cfg(test)]
mod s3_tests;
mod scratch;
pub(crate) mod seal;
pub mod show;
#[cfg(test)]
pub(crate) mod testing;
pub mod verify;
pub mod view;
pub(crate) mod walk;
pub mod wkey;
pub(crate) mod write;

/// Why an entry directly in the configuration directory is reserved.
fn reserved_work_name(name: &[u8]) -> Option<&'static str> {
    if scratch::is_scratch_name(name) {
        Some("Scratch left out")
    } else if name
        .strip_prefix(b".")
        .and_then(|name| name.strip_suffix(b".publish"))
        .is_some_and(|name| !name.is_empty())
    {
        Some("Catalog being published left out")
    } else {
        None
    }
}
