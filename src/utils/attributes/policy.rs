//! Names in the catalog are bytes, in their native namespace.

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Name {
    Plain,
    Protected,
    Access,
    Default,
    Nfs4,
    Ignore,
    Excluded(u8),
}

pub(super) const LINUX: u8 = 1;
pub(super) const MACOS: u8 = 2;
pub(super) const FREEBSD: u8 = 3;
pub(crate) const CAPABILITY_NAME: &[u8] = b"security.capability";

pub(super) fn protected(system: u8, name: &[u8]) -> Name {
    if name.len() > 255 || name.contains(&0) {
        return Name::Excluded(super::OTHER);
    }
    match (system, name) {
        (
            LINUX,
            // Local labels and attachment state follow the destination's policy.
            b"security.selinux" | b"security.apparmor"
            // restorecon caches which directories it has already relabeled.
            | b"security.sehash"
            // Integrity metadata binds the inode or data to the local policy.
            | b"security.ima" | b"security.evm"
            // XFS exposes the same ACLs through system.posix_acl_{access,default}.
            | b"trusted.SGI_ACL_FILE" | b"trusted.SGI_ACL_DEFAULT",
        )
        // UFS stores these ACLs in the system namespace.
        | (FREEBSD, b"system.nfs4.acl") => Name::Ignore,
        (LINUX, _) if name.starts_with(b"security.SMACK64") => Name::Ignore,
        // Overlay bookkeeping describes the source mount and its layers.
        (LINUX, _) if name.starts_with(b"trusted.overlay.") => Name::Ignore,
        (FREEBSD, _) if name.starts_with(b"system.posix1e.") => Name::Ignore,
        (
            LINUX,
            [b's', b'e', b'c', b'u', b'r', b'i', b't', b'y', b'.', _, ..]
            | [b't', b'r', b'u', b's', b't', b'e', b'd', b'.', _, ..],
        )
        | (FREEBSD, [b's', b'y', b's', b't', b'e', b'm', b'.', _, ..]) => Name::Protected,
        _ => Name::Excluded(super::OTHER),
    }
}

/// Formats 1 and 2 contain masks alone. Format 3 also contains a namespace UID.
pub(super) fn portable_capability(value: &[u8]) -> bool {
    value
        .split_first_chunk::<4>()
        .is_some_and(|(magic, masks)| {
            matches!(
                (u32::from_le_bytes(*magic) & !1, masks.len()),
                (0x0100_0000, 8) | (0x0200_0000, 16)
            )
        })
}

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
            _ if name.starts_with(b"security.") || name.starts_with(b"trusted.") => {
                protected(system, name)
            }
            _ if name.starts_with(b"user.overlay.") => Name::Ignore,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_names_distinguish_local_metadata_and_the_system_namespace() {
        for (name, expected) in [
            (b"security.selinux".as_slice(), Name::Ignore),
            (b"security.sehash", Name::Ignore),
            (b"security.apparmor", Name::Ignore),
            (b"security.ima", Name::Ignore),
            (b"security.evm", Name::Ignore),
            (b"security.SMACK64EXEC", Name::Ignore),
            (b"trusted.overlay.opaque", Name::Ignore),
            (b"user.overlay.origin", Name::Ignore),
            (b"trusted.SGI_ACL_FILE", Name::Ignore),
            (b"trusted.SGI_ACL_DEFAULT", Name::Ignore),
            (b"trusted.archive", Name::Protected),
            (b"security.NTACL", Name::Protected),
            (b"security.custom", Name::Protected),
            (CAPABILITY_NAME, Name::Protected),
        ] {
            assert!(classify(LINUX, name) == expected, "{name:?}");
        }
        for name in [
            b"system.posix1e.acl_access".as_slice(),
            b"system.posix1e.acl_default",
            b"system.nfs4.acl",
        ] {
            assert!(protected(FREEBSD, name) == Name::Ignore);
            assert!(classify(FREEBSD, name) == Name::Plain);
        }
        assert!(protected(FREEBSD, b"system.archive") == Name::Protected);
        assert!(protected(MACOS, b"security.custom") != Name::Protected);
        assert!(protected(LINUX, b"security.") != Name::Protected);
    }

    #[test]
    fn only_namespace_independent_capability_encodings_are_portable() {
        let mut old = [0_u8; 12];
        old[3] = 1;
        let mut current = [0_u8; 20];
        current[3] = 2;
        let mut namespaced = [0_u8; 24];
        namespaced[3] = 3;
        assert!(portable_capability(&old));
        assert!(portable_capability(&current));
        assert!(!portable_capability(&namespaced));
        current[0] = 4;
        assert!(!portable_capability(&current));
    }
}
