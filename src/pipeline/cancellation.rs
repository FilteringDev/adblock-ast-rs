use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Waker;

use super::api::PipelineError;
use super::io::cancellation_error;

/// A thread-safe, explicit cancellation handle for one or more pipelines.
///
/// Cancellation is sticky. Cloning the handle shares state; newly started
/// pipelines observe a prior cancellation immediately.
#[derive(Clone, Debug, Default)]
pub struct CancellationToken {
    inner: Arc<CancellationState>,
}

#[derive(Debug, Default)]
struct CancellationState {
    cancelled: AtomicBool,
    next_waiter: AtomicU64,
    wakers: Mutex<HashMap<u64, Waker>>,
}

impl CancellationToken {
    /// Creates a fresh token.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Cancels all pipelines observing this token.
    pub fn cancel(&self) {
        self.inner.cancelled.store(true, Ordering::Release);
        let wakers = self
            .inner
            .wakers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain()
            .map(|(_, waker)| waker)
            .collect::<Vec<_>>();
        for waker in wakers {
            waker.wake();
        }
    }

    /// Returns whether cancellation has been requested.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::Acquire)
    }

    /// Returns [`crate::pipeline::PipelineErrorKind::Cancellation`] after cancellation is requested.
    ///
    /// # Errors
    ///
    /// Returns a typed cancellation error when [`Self::is_cancelled`] is true.
    pub fn check(&self) -> Result<(), PipelineError> {
        if self.is_cancelled() {
            Err(cancellation_error())
        } else {
            Ok(())
        }
    }

    pub(super) fn waiter(&self) -> CancellationWaiter<'_> {
        CancellationWaiter {
            token: self,
            id: self.inner.next_waiter.fetch_add(1, Ordering::Relaxed),
        }
    }

    #[cfg(test)]
    pub(super) fn registered_waiter_count(&self) -> usize {
        self.inner
            .wakers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }
}

pub(super) struct CancellationWaiter<'a> {
    token: &'a CancellationToken,
    id: u64,
}

impl CancellationWaiter<'_> {
    pub(super) fn register_waker(&self, waker: &Waker) -> bool {
        if self.token.is_cancelled() {
            return true;
        }
        let mut wakers = self
            .token
            .inner
            .wakers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if wakers
            .get(&self.id)
            .is_none_or(|registered| !registered.will_wake(waker))
        {
            wakers.insert(self.id, waker.clone());
        }
        drop(wakers);
        self.token.is_cancelled()
    }
}

impl Drop for CancellationWaiter<'_> {
    fn drop(&mut self) {
        self.token
            .inner
            .wakers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.id);
    }
}
