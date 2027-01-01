use super::{AttributeItems, Files, ImagePair, NamesImage, Test, Value, json};
use crate::{db::sqlite::images::rebuild, format1::tree::Generation};
use rusqlite::Connection;

fn recovered(files: &Files, pair: &ImagePair) -> Test<Connection> {
    let path = files.dir.path().join("rebuilt");
    std::fs::File::create_new(&path)?;
    rebuild(&path, pair, Generation::new(4)?)?;
    Ok(Connection::open(path)?)
}

pub(super) fn unread(files: &Files, names: &NamesImage, expected: &Value) -> Test {
    let db = recovered(files, &files.pair()?)?;
    let mut statement = db.prepare(
        "SELECT version_id,path,unread_kind,reason_code FROM UnreadRoots ORDER BY version_id,path",
    )?;
    let mut rows = statement.query([])?;
    let mut actual = Vec::new();
    while let Some(row) = rows.next()? {
        let version: i64 = row.get(0)?;
        let path: Vec<u8> = row.get(1)?;
        let code: i64 = row.get(3)?;
        let path = hex::encode(path);
        let item = match (row.get::<_, i64>(2)?, code) {
            (0, -1) => {
                let mut ids = Vec::new();
                for entry in names.entries(version)?.rows() {
                    let entry = entry?;
                    if entry.state < 2 {
                        ids.push(entry.id);
                    }
                }
                json!({"version":version,"path":path,"code":code,
                       "reason":"descendant over limit","read_entries":ids})
            }
            (0, 0) => json!({"version":version,"path":path,"code":0,"reason":"no failed call"}),
            (0, errno) => json!({"version":version,"path":path,"code":errno,"errno":errno}),
            (1, 2) => json!({"version":version,"path":path,"code":-2,"reason":"vanished"}),
            (2, errno) => json!({"version":version,"path":path,"code":-3 - errno,
                                 "errno":errno,"reason":"missing volume"}),
            other => return Err(format!("unexpected unread root {other:?}").into()),
        };
        actual.push(item);
    }
    if json!(actual) != *expected {
        return Err(format!("expected {expected}, got {actual:?}").into());
    }
    Ok(())
}

pub(super) fn metadata(files: &Files, pair: &ImagePair, expected: &Value) -> Test {
    let entry = pair
        .names()
        .entries(3)?
        .rows()
        .next()
        .ok_or("missing entry")??;
    let states = ["absent", "captured", "unsupported", "lost", "omitted"];
    let mut items = Vec::new();
    if let Some(set) = entry.attrs_id {
        let data = pair.attribute_data(set)?.ok_or("missing set")?;
        for item in AttributeItems::new(&data)? {
            items.push(item?.kind);
        }
    }
    let db = recovered(files, pair)?;
    let (access, default_acl, missing, acl): (i64, i64, i64, i64) = db.query_one(
        "SELECT access_acl,default_acl,attrs_missing,acl_state FROM Entries WHERE entry_id=?",
        [entry.id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    let mut actual = serde_json::Map::new();
    actual.insert(
        "attrs".into(),
        json!(states.get(usize::from(entry.attrs_state))),
    );
    actual.insert(
        "acl".into(),
        json!(states.get(usize::from(entry.acl_state))),
    );
    actual.insert("items".into(), json!(items));
    if entry.attrs_state == 3 {
        actual.insert("keep_unlisted_attrs".into(), json!(missing != 0));
    }
    if entry.acl_state == 1 && access == 3 && default_acl == 3 && missing != 0 {
        actual.insert("acl_issue".into(), json!("no ACL could be read"));
    } else if matches!(entry.acl_state, 1 | 3) || (entry.acl_state == 4 && entry.attrs_state != 4) {
        let unlisted = if access == 2 { default_acl } else { access };
        actual.insert(
            "unlisted_acl".into(),
            json!(match unlisted {
                1 => "absent",
                3 => "unknown",
                _ => return Err(format!("unexpected ACL state {unlisted}").into()),
            }),
        );
    }
    let actual = Value::Object(actual);
    if actual != *expected || (access == 3 || default_acl == 3) && acl != 3 {
        return Err(format!("expected {expected}, got {actual}, working ACL state {acl}").into());
    }
    Ok(())
}
