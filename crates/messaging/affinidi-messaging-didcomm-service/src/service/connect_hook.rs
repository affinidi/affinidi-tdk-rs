//! The on-connect hook: host configuration applied to each new listener ATM
//! before the listener receives anything.

use std::future::Future;
use std::sync::Arc;

use affinidi_messaging_sdk::{ATM, profiles::ATMProfile};
use async_trait::async_trait;

use crate::error::DIDCommServiceError;

/// What an on-connect hook is given: the listener's freshly built ATM and its
/// registered profile.
///
/// The ATM and profile are the ones the listener goes on to receive and send
/// with, so anything the hook sets on them (for example
/// [`ATM::profile_set_tsp_decryption_kids`], feature `tsp`) applies to every
/// frame that connection receives, including the first.
#[derive(Clone)]
#[non_exhaustive]
pub struct ConnectContext {
    listener_id: String,
    atm: ATM,
    profile: Arc<ATMProfile>,
}

impl ConnectContext {
    pub(crate) fn new(listener_id: String, atm: ATM, profile: Arc<ATMProfile>) -> Self {
        Self {
            listener_id,
            atm,
            profile,
        }
    }

    /// The id of the listener connecting ([`ListenerConfig::id`](crate::ListenerConfig::id)).
    pub fn listener_id(&self) -> &str {
        &self.listener_id
    }

    /// The listener's ATM. A cheap clone of it may be kept, but it is replaced
    /// on the listener's next restart, when the hook runs again with the new
    /// one.
    pub fn atm(&self) -> &ATM {
        &self.atm
    }

    /// The listener's profile, already registered with [`atm`](Self::atm).
    pub fn profile(&self) -> &Arc<ATMProfile> {
        &self.profile
    }
}

/// Configures each new listener ATM before the listener receives anything.
///
/// Registered with [`AffinidiMessageServiceBuilder::on_connect`](crate::AffinidiMessageServiceBuilder::on_connect),
/// it runs for every listener of the service, including those added later
/// with `add_listener`, each time the listener builds a new ATM: on its first
/// connect and on every restart (a failed connect, a listener that failed, or
/// a transport that stopped). It runs after the ATM and profile are created and
/// registered and the mediator websocket is opened, and **before** the listener
/// publishes the connection (so `send_message` still returns `NotConnected` and
/// `wait_connected` waits), emits [`ListenerEvent::Connected`](crate::ListenerEvent::Connected),
/// sets the ACL mode or handles any frame, live or from the offline drain.
/// Frames that reach the websocket meanwhile stay queued until it returns.
///
/// A websocket drop that the SDK reconnects by itself keeps the same ATM, and
/// with it whatever the hook set, so the hook is not run again for it.
///
/// **An error fails the connect attempt.** The websocket is closed, the
/// listener emits `Disconnected` with the error and the listener's
/// [`RestartPolicy`](crate::RestartPolicy) decides whether it tries again
/// (by default it does, with backoff); a policy that gives up leaves the
/// listener [`Failed`](crate::ListenerState::Failed). A listener therefore never
/// receives on an ATM its hook did not configure. A panic in the hook is
/// treated as an error.
///
/// The hook is not given a deadline. One that never returns holds the listener
/// in `Connecting` (shutdown still stops it), so bound slow work yourself.
#[async_trait]
pub trait ConnectHook: Send + Sync + 'static {
    async fn on_connect(&self, ctx: ConnectContext) -> Result<(), DIDCommServiceError>;
}

/// A [`ConnectHook`] made from an async function or closure; see
/// [`connect_hook_fn`].
#[derive(Clone)]
pub struct ConnectHookFn<F> {
    f: F,
}

/// Make a [`ConnectHook`] from an async function or closure taking a
/// [`ConnectContext`].
///
/// ```no_run
/// use affinidi_messaging_didcomm_service::{ConnectContext, DIDCommServiceError, connect_hook_fn};
///
/// let hook = connect_hook_fn(|ctx: ConnectContext| async move {
///     tracing::info!(listener = %ctx.listener_id(), "listener connected");
///     Ok::<(), DIDCommServiceError>(())
/// });
/// # let _ = hook;
/// ```
pub fn connect_hook_fn<F, Fut>(f: F) -> ConnectHookFn<F>
where
    F: Fn(ConnectContext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), DIDCommServiceError>> + Send + 'static,
{
    ConnectHookFn { f }
}

#[async_trait]
impl<F, Fut> ConnectHook for ConnectHookFn<F>
where
    F: Fn(ConnectContext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), DIDCommServiceError>> + Send + 'static,
{
    async fn on_connect(&self, ctx: ConnectContext) -> Result<(), DIDCommServiceError> {
        (self.f)(ctx).await
    }
}

/// Run `hook` on `ctx`, turning a panic into an error. The hook runs as its
/// own task so a panic cannot unwind through the listener; the task is
/// aborted if this future is dropped (shutdown during connect).
pub(crate) async fn run_hook(
    hook: Arc<dyn ConnectHook>,
    ctx: ConnectContext,
) -> Result<(), DIDCommServiceError> {
    let listener_id = ctx.listener_id.clone();
    let mut task = tokio::task::JoinSet::new();
    task.spawn(async move { hook.on_connect(ctx).await });
    let outcome = match task.join_next().await {
        Some(Ok(result)) => result,
        Some(Err(e)) if e.is_panic() => Err(DIDCommServiceError::Internal(
            "the on-connect hook panicked".into(),
        )),
        Some(Err(_)) | None => Err(DIDCommServiceError::Internal(
            "the on-connect hook was cancelled".into(),
        )),
    };
    outcome.map_err(|source| DIDCommServiceError::ConnectHook {
        listener_id,
        source: Box::new(source),
    })
}
