//! Names in the catalog are bytes, in their native namespace.

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Name {
    Plain,
    Access,
    Default,
    Nfs4,
    Ignore,
    Excluded(u8),
}

pub(super) const LINUX: u8 = 1;
pub(super) const MACOS: u8 = 2;
pub(super) const FREEBSD: u8 = 3;

pub(super) fn classify(system: u8, name: &[u8]) -> Name {
    if name.is_empty() || name.len() > 255 || name.contains(&0) {
        return Name::Excluded(super::OTHER);
    }
    match system {
        LINUX => match name {
            super::posix::ACCESS => Name::Access,
            super::posix::DEFAULT => Name::Default,
            super::nfs4::NAME => Name::Nfs4,
            b"system.richacl"
            | b"system.cifs_acl"
            | b"system.cifs_ntsd"
            | b"system.cifs_ntsd_full"
            | b"system.smb3_acl"
            | b"system.smb3_ntsd"
            | b"system.smb3_ntsd_full"
            | b"system.smb3_ntsd_sacl" => Name::Excluded(super::ACL_KIND),
            b"security.capability" => Name::Excluded(super::CAPABILITY),
            _ if name.starts_with(b"security.")
                || name.starts_with(b"trusted.")
                || name.starts_with(b"user.overlay.") =>
            {
                Name::Ignore
            }
            _ if name.starts_with(b"user.") && name.len() > 5 => Name::Plain,
            _ => Name::Excluded(super::OTHER),
        },
        MACOS => match name {
            b"com.apple.provenance"
            | b"com.apple.macl"
            | b"com.apple.rootless"
            | b"com.apple.decmpfs"
            | b"com.apple.quarantine"
            | b"com.apple.system.Security"
            | b"com.apple.lastuseddate#PS" => Name::Ignore,
            b"com.apple.ResourceFork" | b"com.apple.FinderInfo" => Name::Plain,
            _ if name.starts_with(b"com.apple.metadata:") => Name::Plain,
            // No assumptions about what an undocumented Apple name grants.
            _ if name.starts_with(b"com.apple.fs.") || name.starts_with(b"system.") => Name::Ignore,
            _ if name.starts_with(b"com.apple.") => Name::Excluded(super::OTHER),
            _ => Name::Plain,
        },
        FREEBSD if name.len() <= 255 - b"user.".len() => Name::Plain,
        _ => Name::Excluded(super::OTHER),
    }
}
