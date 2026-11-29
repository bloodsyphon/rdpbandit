//! Cancellation primitives for one RDP connection attempt.
//!
//! A connection attempt is cancelled independently of the active-session command
//! queue. The same token is checked by every setup stage, by the asynchronous
//! certificate decision, and by the UI gate that decides whether a late event may
//! still affect the tree, canvas, or trust store.

use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::{Notify, oneshot};

use super::cert::CertDecision;

/// A one-shot cancellation flag shared by the UI and the session worker.
#[derive(Debug, Clone, Default)]
pub struct CancelToken {
    inner: Arc<CancelInner>,
}

#[derive(Debug, Default)]
struct CancelInner {
    cancelled: AtomicBool,
    notify: Notify,
}

impl CancelToken {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Mark the attempt cancelled. Returns `true` only for the first caller.
    pub fn cancel(&self) -> bool {
        if self.inner.cancelled.swap(true, Ordering::SeqCst) {
            false
        } else {
            self.inner.notify.notify_waiters();
            true
        }
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::SeqCst)
    }

    /// Fail immediately when the attempt has already been cancelled.
    pub fn check(&self) -> Result<(), Cancelled> {
        if self.is_cancelled() {
            Err(Cancelled)
        } else {
            Ok(())
        }
    }

    /// Wait until the attempt is cancelled.
    pub async fn cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        let notified = self.inner.notify.notified();
        tokio::pin!(notified);
        // Register before re-checking so cancellation cannot be lost between the
        // flag test and the first poll of the notification future.
        notified.as_mut().enable();
        if self.is_cancelled() {
            return;
        }
        notified.await;
    }
}

/// The attempt was cancelled before its current stage could finish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cancelled;

impl fmt::Display for Cancelled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RDP connection attempt cancelled")
    }
}

impl std::error::Error for Cancelled {}

/// Ordered setup stages. A stage may only be entered while the attempt is live.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SetupStage {
    Tcp,
    Negotiation,
    Tls,
    Certificate,
    Authentication,
    Active,
}

/// Gate checked before every setup stage and while waiting on setup I/O.
///
/// The guard does not own the token, so the UI can cancel the attempt from a
/// different thread while a worker is parked in one of these stages.
pub struct SetupGuard<'a> {
    cancel: &'a CancelToken,
}

impl<'a> SetupGuard<'a> {
    #[must_use]
    pub fn new(cancel: &'a CancelToken) -> Self {
        Self { cancel }
    }

    /// Enter `stage` only if cancellation has not won yet.
    pub fn enter(&self, _stage: SetupStage) -> Result<(), Cancelled> {
        self.cancel.check()
    }

    /// Race one setup await against cancellation, releasing the await promptly.
    pub async fn race<T>(&self, future: impl Future<Output = T>) -> Result<T, Cancelled> {
        if self.cancel.is_cancelled() {
            return Err(Cancelled);
        }
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => Err(Cancelled),
            value = future => {
                // A value that raced with cancellation belongs to the cancelled
                // attempt: do not let it unlock the next stage.
                self.cancel.check().map(|()| value)
            }
        }
    }
}

/// Await a certificate decision without blocking a runtime worker.
///
/// Cancellation dismisses the wait even if the user never answers. A decision
/// that arrives after cancellation is discarded rather than returned, so it
/// cannot unlock authentication or certificate persistence for a dead attempt.
pub async fn await_cert_decision(
    responder: oneshot::Receiver<CertDecision>,
    cancel: &CancelToken,
) -> Option<CertDecision> {
    if cancel.is_cancelled() {
        return None;
    }
    let decision = tokio::select! {
        biased;
        () = cancel.cancelled() => return None,
        decision = responder => decision.ok(),
    };
    if cancel.is_cancelled() {
        None
    } else {
        decision
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::sync::{mpsc, oneshot, Notify};
    use tokio::time::timeout;

    use super::*;

    fn assert_cancelled<T>(result: Result<T, Cancelled>) {
        assert_eq!(result.err(), Some(Cancelled));
    }

    #[tokio::test]
    async fn cancellation_releases_a_stalled_setup_step_and_stops_later_stages() {
        let cancel = CancelToken::new();
        let (stage_tx, mut stage_rx) = mpsc::unbounded_channel();
        let (started_tx, started_rx) = oneshot::channel();
        let stalled = Arc::new(Notify::new());

        let task = tokio::spawn({
            let cancel = cancel.clone();
            let stalled = Arc::clone(&stalled);
            async move {
                let guard = SetupGuard::new(&cancel);
                guard.enter(SetupStage::Tcp)?;
                let _ = stage_tx.send(SetupStage::Tcp);
                let _ = started_tx.send(());
                // A peer that never completes the current I/O step.
                guard.race(stalled.notified()).await?;
                guard.enter(SetupStage::Negotiation)?;
                let _ = stage_tx.send(SetupStage::Negotiation);
                Ok::<(), Cancelled>(())
            }
        });

        started_rx.await.expect("stand-in reached its stalled step");
        cancel.cancel();

        let outcome = timeout(Duration::from_secs(1), task)
            .await
            .expect("cancel released the stalled setup step")
            .expect("stand-in task did not panic");
        assert_cancelled(outcome);
        assert_eq!(stage_rx.try_recv(), Ok(SetupStage::Tcp));
        assert!(stage_rx.try_recv().is_err(), "later setup stage started after cancel");
    }

    #[tokio::test]
    async fn cancel_dismisses_an_open_certificate_prompt_and_rejects_a_stale_decision() {
        let cancel = CancelToken::new();
        let (prompt_tx, prompt_rx) = oneshot::channel::<CertDecision>();
        let (reached_tx, reached_rx) = oneshot::channel();
        let (later_tx, mut later_rx) = mpsc::unbounded_channel();

        let task = tokio::spawn({
            let cancel = cancel.clone();
            async move {
                let guard = SetupGuard::new(&cancel);
                guard.enter(SetupStage::Certificate)?;
                let _ = reached_tx.send(());
                let decision = await_cert_decision(prompt_rx, &cancel).await;
                if decision.is_some() {
                    guard.enter(SetupStage::Authentication)?;
                    let _ = later_tx.send(SetupStage::Authentication);
                }
                Ok::<_, Cancelled>(decision)
            }
        });

        reached_rx.await.expect("stand-in opened the certificate prompt");
        cancel.cancel();

        let decision = timeout(Duration::from_secs(1), task)
            .await
            .expect("cancel released the certificate wait")
            .expect("stand-in task did not panic")
            .expect("stand-in completed");
        assert_eq!(decision, None);
        assert!(prompt_tx.send(CertDecision::TrustForever).is_err());
        assert!(later_rx.try_recv().is_err(), "authentication started after cancel");
    }

    #[tokio::test]
    async fn approval_unblocks_authentication_but_cancellation_wins_a_ready_decision() {
        let cancel = CancelToken::new();
        let (tx, rx) = oneshot::channel();
        tx.send(CertDecision::TrustOnce).expect("prompt responder alive");
        assert_eq!(
            await_cert_decision(rx, &cancel).await,
            Some(CertDecision::TrustOnce)
        );

        let cancel = CancelToken::new();
        let (tx, rx) = oneshot::channel();
        tx.send(CertDecision::TrustForever).expect("prompt responder alive");
        cancel.cancel();
        assert_eq!(
            await_cert_decision(rx, &cancel).await,
            None,
            "a decision already queued when cancellation wins must be discarded"
        );
    }

    #[test]
    fn activation_after_cancel_is_rejected() {
        let cancel = CancelToken::new();
        let guard = SetupGuard::new(&cancel);
        guard.enter(SetupStage::Active).expect("live attempt may activate");
        cancel.cancel();
        assert_eq!(guard.enter(SetupStage::Active), Err(Cancelled));
    }
}