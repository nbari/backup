//! Test-only stops at durable boundaries of a live prune.

use anyhow::Result;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::engine) enum Point {
    Preview,
    AfterPlan,
    MarkRebuilt,
    BeforeHeadNames,
    BeforeHeadScan,
    BeforeHeadReproof,
    BeforeHeadDispatchFence,
    BeforeSelection,
    AfterMark,
    SurvivorRead(i64),
    BeforeMark,
    BeforeCleanup,
    BarrierAcknowledged,
    BeforeSweep,
    AfterHeads,
    BeforePackRequest,
    AfterPackRequest,
    Bound(&'static str),
    Sent(&'static str),
    Confirmed(&'static str),
    BeforeBarrierClear,
    BeforeCount,
}

tokio::task_local! {
    pub(in crate::engine) static OPEN_LISTING: ();
    pub(in crate::engine) static HOOK: Box<dyn Fn(Point) -> Result<()> + Send + Sync>;
}

pub(in crate::engine) fn check(point: Point) -> Result<()> {
    HOOK.try_with(|hook| hook(point)).unwrap_or(Ok(()))
}
