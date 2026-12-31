use rusqlite::{Connection, Row};
use subtle::ConstantTimeEq as _;

use super::{Result, checked, database::prepare, refuse, reject, require, sql};

const INLINE_MAX: u64 = 65_536;
const FRAMING: (&str, &str) = ("AttributeSets", "item framing");

/// An attribute item to preserve and report if it cannot be restored.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttributeIssue {
    UnknownType,
    Name,
    Platform,
    PosixAcl,
    NfsAcl,
    MacosAcl,
    UnsupportedAcl,
}

/// A borrowed item, including unrecognized items and their unmodified bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AttributeItem<'a> {
    pub index: u32,
    pub kind: u8,
    pub name: &'a [u8],
    pub value_len: u64,
    /// Absent for an indirect value.
    pub inline: Option<&'a [u8]>,
}

/// Iterate framed items. Validation never allocates based on the item count.
pub struct AttributeItems<'a> {
    data: &'a [u8],
    count: u32,
    next: u32,
    previous: Option<(u8, &'a [u8])>,
}

impl<'a> AttributeItems<'a> {
    /// # Errors
    /// Refuses a missing or invalid count. Iteration checks the remaining frames.
    pub fn new(mut data: &'a [u8]) -> Result<Self> {
        let count = u32::from_be_bytes(take_array(&mut data).ok_or(framing())?);
        require(
            count > 0 && u64::from(count) <= (data.len() / 13) as u64,
            FRAMING.0,
            FRAMING.1,
        )?;
        Ok(Self {
            data,
            count,
            next: 0,
            previous: None,
        })
    }

    fn item(&mut self) -> Result<AttributeItem<'a>> {
        let kind = u8::from_be_bytes(take_array(&mut self.data).ok_or(framing())?);
        let width = u32::from_be_bytes(take_array(&mut self.data).ok_or(framing())?) as usize;
        let value_len = u64::from_be_bytes(take_array(&mut self.data).ok_or(framing())?);
        require(i64::try_from(value_len).is_ok(), FRAMING.0, FRAMING.1)?;
        let name = take(&mut self.data, width).ok_or(framing())?;
        let inline = if value_len <= INLINE_MAX {
            Some(
                take(
                    &mut self.data,
                    usize::try_from(value_len).map_err(|_| framing())?,
                )
                .ok_or(framing())?,
            )
        } else {
            None
        };
        require(
            self.previous.is_none_or(|previous| previous < (kind, name)),
            "AttributeSets",
            "item order",
        )?;
        self.previous = Some((kind, name));
        let index = self.next;
        self.next += 1;
        if self.next == self.count {
            require(self.data.is_empty(), "AttributeSets", "item trailing bytes")?;
        }
        Ok(AttributeItem {
            index,
            kind,
            name,
            value_len,
            inline,
        })
    }
}

impl<'a> Iterator for AttributeItems<'a> {
    type Item = Result<AttributeItem<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.next == self.count {
            return None;
        }
        let item = self.item();
        if item.is_err() {
            self.next = self.count;
        }
        Some(item)
    }
}

fn framing() -> super::Refusal {
    refuse(FRAMING.0, FRAMING.1)
}

fn take<'a>(data: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (value, rest) = data.split_at_checked(len)?;
    *data = rest;
    Some(value)
}

fn take_array<const N: usize>(data: &mut &[u8]) -> Option<[u8; N]> {
    take(data, N)?.try_into().ok()
}

pub(super) fn check(db: &Connection) -> Result<()> {
    reject(
        db,
        "AttributeSets",
        "row bounds",
        "
        SELECT 1 FROM c.AttributeSets WHERE set_id<=0",
    )?;
    reject(db, "AttributeContents", "row bounds", "
        SELECT 1 FROM c.AttributeContents WHERE min(set_id,content_id)<=0 OR item NOT BETWEEN 0 AND 4294967295")?;
    reject(db, "AttributeContents", "set reference", "
        SELECT 1 FROM c.AttributeContents a LEFT JOIN c.AttributeSets s USING(set_id) WHERE s.set_id IS NULL")?;
    checked(
        db.execute_batch(
            "
        CREATE TABLE AttributeHashes(hash BLOB PRIMARY KEY) WITHOUT ROWID;
        INSERT INTO AttributeHashes SELECT hash FROM c.AttributeSets;
        DROP TABLE AttributeHashes;",
        ),
        "AttributeSets",
        "unique hashes",
    )?;
    check_bindings(db)
}

fn check_bindings(db: &Connection) -> Result<()> {
    let mut sets = sql(prepare(db, "SELECT set_id,hash,data FROM c.AttributeSets"))?;
    let mut bindings = sql(prepare(
        db,
        "
        SELECT a.item,c.size,c.form,CASE c.form WHEN 1 THEN k.hash WHEN 2 THEN c.hash END
        FROM c.AttributeContents a LEFT JOIN c.Contents c USING(content_id)
        LEFT JOIN c.Chunks k ON k.chunk_id=c.chunk_id WHERE a.set_id=? ORDER BY a.item
    ",
    ))?;
    let mut rows = sql(sets.query([]))?;
    while let Some(row) = sql(rows.next())? {
        let set: i64 = sql(row.get(0))?;
        let hash = sql(row.get_ref(1).and_then(|v| Ok(v.as_blob()?)))?;
        let data = sql(row.get_ref(2).and_then(|v| Ok(v.as_blob()?)))?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(data);
        let mut indirect = sql(bindings.query([set]))?;
        for item in AttributeItems::new(data)? {
            let item = item?;
            if item.inline.is_none() {
                let binding =
                    sql(indirect.next())?.ok_or(refuse("AttributeContents", "indirect binding"))?;
                hash_binding(binding, item, &mut hasher)?;
            }
        }
        require(
            sql(indirect.next())?.is_none(),
            "AttributeContents",
            "indirect binding",
        )?;
        require(
            bool::from(hasher.finalize().as_bytes().ct_eq(hash)),
            "AttributeSets",
            "hash and indirect identities",
        )?;
    }
    Ok(())
}

fn hash_binding(row: &Row<'_>, item: AttributeItem<'_>, hasher: &mut blake3::Hasher) -> Result<()> {
    const TABLE: &str = "AttributeContents";
    const RULE: &str = "indirect binding";
    let index: u32 = checked(row.get(0), TABLE, RULE)?;
    let size: i64 = checked(row.get(1), TABLE, RULE)?;
    let form: u8 = checked(row.get(2), TABLE, RULE)?;
    let identity = checked(row.get_ref(3).and_then(|v| Ok(v.as_blob()?)), TABLE, RULE)?;
    require(
        index == item.index
            && u64::try_from(size) == Ok(item.value_len)
            && matches!(form, 1 | 2)
            && identity.len() == 32,
        TABLE,
        RULE,
    )?;
    hasher
        .update(&index.to_be_bytes())
        .update(&[form])
        .update(identity);
    Ok(())
}

impl AttributeItem<'_> {
    /// Identify an issue with an item on the version's system. Supply verified
    /// content bytes as `value` for an indirect item, or omit them to check
    /// only its name and platform. A restore keeps an unsupported ACL whole.
    #[must_use]
    pub fn issue(
        self,
        system: &str,
        directory: bool,
        value: Option<&[u8]>,
    ) -> Option<AttributeIssue> {
        use AttributeIssue as Issue;
        let name = self.name;
        match self.kind {
            1 | 6 if name.is_empty() || name.len() > 255 || name.contains(&0) => {
                return Some(Issue::Name);
            }
            1 | 6 if !attribute_namespace(self.kind, name, system) => return Some(Issue::Name),
            2..=5 if !name.is_empty() => return Some(Issue::Name),
            1..=6 => {}
            _ => return Some(Issue::UnknownType),
        }
        let value = self.inline.or(value);
        if let Some(value) = value {
            let status = match self.kind {
                2 | 3 => posix_acl(value).ok_or(Issue::PosixAcl),
                4 => nfs_acl(value).ok_or(Issue::NfsAcl),
                5 => macos_acl(value).ok_or(Issue::MacosAcl),
                _ => Ok(true),
            };
            match status {
                Err(issue) => return Some(issue),
                Ok(false) => return Some(Issue::UnsupportedAcl),
                Ok(true) => {}
            }
        }
        match self.kind {
            3 if !directory => Some(Issue::Platform),
            2 | 3 if !matches!(system, "linux" | "freebsd") => Some(Issue::Platform),
            4 if !matches!(system, "linux" | "freebsd") => Some(Issue::Platform),
            5 if system != "macos" => Some(Issue::Platform),
            _ => None,
        }
    }
}

fn attribute_namespace(kind: u8, name: &[u8], system: &str) -> bool {
    let prefix = |p: &[u8]| name.strip_prefix(p).is_some_and(|tail| !tail.is_empty());
    match (system, kind) {
        ("linux", 1) => prefix(b"user.") || prefix(b"system."),
        ("linux", 6) => prefix(b"security.") || prefix(b"trusted."),
        ("freebsd", 1) => prefix(b"user."),
        ("freebsd", 6) => prefix(b"system."),
        _ => true,
    }
}

fn posix_acl(mut value: &[u8]) -> Option<bool> {
    if u32::from_le_bytes(take_array(&mut value)?) != 2 {
        return Some(false);
    }
    if value.len() % 8 != 0 {
        return None;
    }
    let mut base = 0_u16;
    let mut named = false;
    let mut previous = (0, 0);
    while !value.is_empty() {
        let tag = u16::from_le_bytes(take_array(&mut value)?);
        let permissions = u16::from_le_bytes(take_array(&mut value)?);
        let id = u32::from_le_bytes(take_array(&mut value)?);
        if !matches!(tag, 1 | 2 | 4 | 8 | 16 | 32) || permissions > 7 || (tag, id) <= previous {
            return Some(false);
        }
        if matches!(tag, 2 | 8) {
            named = true;
            if id == u32::MAX {
                return Some(false);
            }
        } else {
            if id != u32::MAX || base & tag != 0 {
                return Some(false);
            }
            base |= tag;
        }
        previous = (tag, id);
    }
    Some(base & 0x25 == 0x25 && (!named || base & 0x10 != 0))
}

fn nfs_acl(mut value: &[u8]) -> Option<bool> {
    let count = u32::from_be_bytes(take_array(&mut value)?);
    let mut supported = true;
    for _ in 0..count {
        let tag = u32::from_be_bytes(take_array(&mut value)?);
        let flags = u32::from_be_bytes(take_array(&mut value)?);
        let rights = u32::from_be_bytes(take_array(&mut value)?);
        let width = u32::from_be_bytes(take_array(&mut value)?) as usize;
        let who = take(&mut value, width)?;
        let padding = take(&mut value, (4 - width % 4) % 4)?;
        if padding.iter().any(|&byte| byte != 0) {
            return None;
        }
        let numeric = !who.is_empty()
            && who.iter().all(u8::is_ascii_digit)
            && std::str::from_utf8(who)
                .ok()
                .and_then(|n| n.parse::<u32>().ok())
                .is_some();
        supported &= tag <= 3
            && (tag >= 2 || flags & 0x30 == 0)
            && flags & !0xff == 0
            && rights & !0x1f_07ff == 0
            && (numeric || matches!(who, b"OWNER@" | b"GROUP@" | b"EVERYONE@"));
    }
    value.is_empty().then_some(supported)
}

fn macos_acl(mut value: &[u8]) -> Option<bool> {
    let acl_flags = u32::from_be_bytes(take_array(&mut value)?);
    let count = u32::from_be_bytes(take_array(&mut value)?);
    if u64::from(count) * 24 != value.len() as u64 {
        return None;
    }
    let mut supported = acl_flags & !0x0003_0000 == 0;
    for _ in 0..count {
        take(&mut value, 16)?;
        let flags = u32::from_be_bytes(take_array(&mut value)?);
        let rights = u32::from_be_bytes(take_array(&mut value)?);
        // While the format lists audit and alarm, macOS does not implement
        // them. Preserve the item and report it as unsupported on restore.
        supported &=
            matches!(flags & 0x0f, 1 | 2) && flags & !0x01ff == 0 && rights & !0x01f0_3ffe == 0;
    }
    Some(supported)
}
