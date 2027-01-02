//! The UDP flows open through one TUN, and which of them makes room for a new one.
//!
//! One client can contact thousands of addresses in seconds, as BitTorrent
//! does, and most never answer. If `max_udp_destinations` refused the next flow,
//! that client would keep everybody out until its flows had idled away, so the
//! flow that has been silent for longest is closed instead.
//!
//! Like connection tracking, this spares a flow whose client went on sending
//! after a reply: a call, a game or a QUIC connection may be quiet for a while
//! and still be in use. Such flows are protected until they hold three quarters
//! of the limit, so that a new flow still has time to get its first reply.

use std::sync::Arc;

use lru::LruCache;
use parking_lot::Mutex;
use tokio::sync::oneshot;

use crate::resources::{Budget, BudgetPermit};

pub(crate) struct FlowTable {
    slots: Arc<Budget>,
    open: Mutex<OpenFlows>,
}

/// Flows by their last datagram. Dropping the sender closes the flow.
struct OpenFlows {
    next_id: u64,
    unconfirmed: LruCache<u64, oneshot::Sender<()>>,
    confirmed: LruCache<u64, oneshot::Sender<()>>,
}

impl FlowTable {
    pub(crate) fn new(slots: Arc<Budget>) -> Self {
        Self {
            slots,
            open: Mutex::new(OpenFlows {
                next_id: 0,
                unconfirmed: LruCache::unbounded(),
                confirmed: LruCache::unbounded(),
            }),
        }
    }

    pub(crate) fn slots(&self) -> &Arc<Budget> {
        &self.slots
    }

    /// A place for one more flow, taken from an open one at the limit. None
    /// when every place belongs to a flow that is still being set up.
    pub(crate) async fn admit(&self) -> Option<BudgetPermit> {
        loop {
            // Before the attempt, so that a release in between is not missed.
            let released = self.slots.released();
            if let Some(permit) = self.slots.acquire(1) {
                return Some(permit);
            }
            if !self.close_one() {
                return None;
            }
            released.await;
        }
    }

    /// Closes the flow that can best be spared. False when none is open.
    fn close_one(&self) -> bool {
        let limit = self.slots.limit().unwrap_or(usize::MAX);
        let mut open = self.open.lock();
        let closed = if open.confirmed.len() > limit - limit.div_ceil(4) {
            open.confirmed.pop_lru()
        } else {
            open.unconfirmed
                .pop_lru()
                .or_else(|| open.confirmed.pop_lru())
        };
        closed.is_some()
    }

    /// Lists a flow that is set up. The receiver completes when it has to close.
    pub(crate) fn open(self: &Arc<Self>, permit: BudgetPermit) -> (Flow, oneshot::Receiver<()>) {
        let (close, closed) = oneshot::channel();
        let mut open = self.open.lock();
        let id = open.next_id;
        open.next_id += 1;
        open.unconfirmed.push(id, close);
        drop(open);
        let flow = Flow {
            table: self.clone(),
            id,
            answered: false,
            _permit: permit,
        };
        (flow, closed)
    }
}

/// An open flow and its place in the table.
pub(crate) struct Flow {
    table: Arc<FlowTable>,
    id: u64,
    answered: bool,
    _permit: BudgetPermit,
}

impl Flow {
    pub(crate) fn received(&mut self) {
        self.answered = true;
        self.touch(false);
    }

    pub(crate) fn sent(&self) {
        self.touch(self.answered);
    }

    fn touch(&self, confirm: bool) {
        let mut open = self.table.open.lock();
        if confirm && let Some(close) = open.unconfirmed.pop(&self.id) {
            open.confirmed.push(self.id, close);
            return;
        }
        open.unconfirmed.promote(&self.id);
        open.confirmed.promote(&self.id);
    }
}

impl Drop for Flow {
    fn drop(&mut self) {
        let mut open = self.table.open.lock();
        open.unconfirmed.pop(&self.id);
        open.confirmed.pop(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(limit: usize) -> Arc<FlowTable> {
        Arc::new(FlowTable::new(Arc::new(Budget::new(Some(limit)))))
    }

    async fn flow(table: &Arc<FlowTable>) -> (Flow, oneshot::Receiver<()>) {
        table.open(table.admit().await.unwrap())
    }

    /// Whether admitting one more flow closes this one.
    async fn gives_way(table: &Arc<FlowTable>, closed: &mut oneshot::Receiver<()>) -> bool {
        let mut admit = Box::pin(table.admit());
        // Nobody releases the place here, so the admission stays pending.
        assert!(futures::poll!(&mut admit).is_pending());
        closed.try_recv() == Err(oneshot::error::TryRecvError::Closed)
    }

    #[tokio::test]
    async fn the_longest_silent_flow_gives_way() {
        for touch in [false, true] {
            let table = table(2);
            let (mut first, mut first_closed) = flow(&table).await;
            let (_second, _second_closed) = flow(&table).await;
            if touch {
                first.received();
            }
            assert_eq!(gives_way(&table, &mut first_closed).await, !touch);
        }
    }

    #[tokio::test]
    async fn a_confirmed_flow_outlasts_later_unconfirmed_ones() {
        let table = table(2);
        let (mut call, mut call_closed) = flow(&table).await;
        call.sent();
        call.received();
        call.sent();
        let (mut one_reply, mut one_reply_closed) = flow(&table).await;
        one_reply.received();
        assert!(gives_way(&table, &mut one_reply_closed).await);
        assert!(call_closed.try_recv() == Err(oneshot::error::TryRecvError::Empty));
    }

    #[tokio::test]
    async fn confirmed_flows_leave_room_for_new_ones() {
        let table = table(8);
        let mut confirmed = Vec::new();
        for _ in 0..7 {
            let (mut flow, closed) = flow(&table).await;
            flow.received();
            flow.sent();
            confirmed.push((flow, closed));
        }
        let (_new, mut new_closed) = flow(&table).await;
        // Seven are more than three quarters of eight.
        assert!(gives_way(&table, &mut confirmed[0].1).await);
        drop(confirmed.remove(0));
        let (_newer, _newer_closed) = flow(&table).await;
        // Six are not.
        assert!(gives_way(&table, &mut new_closed).await);
    }

    #[tokio::test]
    async fn flows_being_set_up_are_not_closed() {
        let table = table(1);
        let permit = table.admit().await.unwrap();
        assert!(table.admit().await.is_none());
        let (flow, closed) = table.open(permit);
        let admitted = table.admit();
        let closing = async {
            assert!(closed.await.is_err());
            drop(flow);
        };
        assert!(tokio::join!(admitted, closing).0.is_some());
    }
}
