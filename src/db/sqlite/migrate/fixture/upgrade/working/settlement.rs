use super::Working;
use anyhow::Result;

impl Working {
    pub(super) fn settled(&self) -> Result<()> {
        let counts: (i64, i64, i64) = self.db()?.query_one(
            "SELECT (SELECT count(*) FROM PackCopies WHERE state='retiring'),
                    (SELECT count(*) FROM DeleteIntents WHERE active AND state='pending' AND kind='pack'),
                    (SELECT count(*) FROM Destinations WHERE prune_barrier_gen != 0)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        assert_eq!(counts, (0, 0, 0));
        Ok(())
    }

    pub(super) fn frozen_deletes(&self, pending: &[i64]) -> Result<()> {
        let db = self.db()?;
        let barriers = db
            .prepare("SELECT prune_barrier_gen FROM Destinations ORDER BY dest_id")?
            .query_map([], |r| r.get::<_, i64>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let rows = db
            .prepare(
                "SELECT intent_id, dest_id, attempt, state, confirmed, name
                 FROM DeleteIntents JOIN Destinations USING(ident)
                 WHERE DeleteIntents.kind='pack' AND active AND barrier_gen=8 ORDER BY intent_id",
            )?
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, bool>(4)?,
                    r.get::<_, String>(5)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let remote = self.remote.objects();
        assert_eq!(rows.len(), 4);
        for ((id, dest, attempt, state, confirmed, name), expected) in
            rows.into_iter()
                .zip([(40, 1, 7), (41, 1, 7), (42, 2, 8), (43, 2, 8)])
        {
            assert_eq!((id, dest, attempt), expected);
            let waiting = pending.contains(&id);
            assert_eq!(
                state,
                if waiting { "pending" } else { "settled" },
                "intent {id}"
            );
            assert_ne!(confirmed, waiting);
            if dest == 2 {
                assert_eq!(
                    remote.contains_key(&format!("{}{name}", self.remote.prefix)),
                    waiting
                );
            }
        }
        let retiring = db
            .prepare(
                "SELECT intent_id FROM PackCopies pc JOIN Packs USING(pack_id)
                 JOIN Destinations USING(dest_id) JOIN DeleteIntents i USING(ident,hash)
                 WHERE pc.state='retiring' AND pc.retired_gen=8 AND i.active AND i.kind='pack'
                 ORDER BY intent_id",
            )?
            .query_map([], |r| r.get::<_, i64>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        assert_eq!(retiring, pending);
        assert_eq!(barriers, [0, if pending.is_empty() { 0 } else { 8 }]);
        Ok(())
    }

    pub(super) async fn resume(&self) -> Result<()> {
        self.frozen_deletes(&[42, 43])?;
        let (expired, reports) = self.prune(0, || anyhow::bail!("missing cache")).await?;
        self.frozen_deletes(&[])?;
        self.settled()?;
        assert_eq!(expired, 0);
        let removed: Vec<_> = reports
            .iter()
            .map(|at| (at.id, at.packs, at.bytes, at.given_up))
            .collect();
        assert_eq!(removed, [(1, 0, 0, 0), (2, 2, 131, 0)]);
        Ok(())
    }
}
