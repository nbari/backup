//! Test-only stops at durable boundaries of a live prune.

use anyhow::Result;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Point {
    Preview,
    BeforeMark,
    BarrierAcknowledged,
    AfterHeads,
    BeforePackRequest,
    AfterPackRequest,
    BeforeBarrierClear,
}

tokio::task_local! {
    pub(super) static HOOK: Box<dyn Fn(Point) -> Result<()> + Send + Sync>;
}

pub(super) fn check(point: Point) -> Result<()> {
    HOOK.try_with(|hook| hook(point)).unwrap_or(Ok(()))
}
