use crate::{ApplicationError, OperationLease, OperationStore};
use std::time::Duration;
use tokio::time::{Instant, sleep_until};

pub(super) const LEASE_SECONDS: u64 = 60;
const RENEW_AFTER: Duration = Duration::from_secs(LEASE_SECONDS / 3);

pub(super) struct LeaseRenewal<'a, O> {
    store: &'a O,
    next: Instant,
}

impl<'a, O: OperationStore> LeaseRenewal<'a, O> {
    pub(super) fn new(store: &'a O) -> Self {
        Self {
            store,
            next: Instant::now() + RENEW_AFTER,
        }
    }

    pub(super) async fn renew(
        &mut self,
        lease: &mut OperationLease,
    ) -> Result<(), ApplicationError> {
        *lease = self.store.renew_lease(lease, LEASE_SECONDS).await?;
        self.next = Instant::now() + RENEW_AFTER;
        Ok(())
    }

    // Keep a single provider future across renewals. When a renewal is due,
    // pause that future until ownership is confirmed and drop it on failure.
    pub(super) async fn run<T>(
        &mut self,
        lease: &mut OperationLease,
        work: impl Future<Output = Result<T, ApplicationError>>,
    ) -> Result<T, ApplicationError> {
        tokio::pin!(work);
        loop {
            tokio::select! {
                biased;
                _ = sleep_until(self.next) => self.renew(lease).await?,
                result = &mut work => return result,
            }
        }
    }
}
