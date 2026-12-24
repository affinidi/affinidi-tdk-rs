//! The on-connect hook: host configuration applied to each new listener ATM
//! before the listener receives anything.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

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
    ///
    /// Do not use a clone kept from an attempt that failed (the hook returned
    /// an error, panicked, timed out or was cancelled by shutdown): the
    /// listener has deregistered its profile from that ATM and closed its
    /// websocket, and never uses it again.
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
/// sets the ACL mode or dispatches any frame, live or from the offline drain.
///
/// **What it guarantees, and what it does not.** Nothing reaches the
/// listener's handlers, and no **TSP** frame is unpacked or acked, before the
/// hook returns: the SDK hands TSP frames over still packed and the listener
/// unpacks them only once it is receiving, so TSP frames that arrive meanwhile
/// stay queued at the mediator. **DIDComm** frames are different: the SDK's
/// websocket task unpacks them as they arrive, while the hook may still be
/// running, and deletes from the mediator a frame it cannot unpack for good.
/// So configuration that DIDComm unpacking depends on (secrets, the resolver)
/// belongs in the profile and `TDKConfig` before the listener starts, not in
/// this hook.
///
/// A websocket drop that the SDK reconnects by itself keeps the same ATM, and
/// with it whatever the hook set, so the hook is not run again for it.
///
/// **An error fails the connect attempt**, as do a panic in the hook and a
/// hook still running at its deadline
/// ([`AffinidiMessageServiceBuilder::on_connect_timeout`](crate::AffinidiMessageServiceBuilder::on_connect_timeout),
/// default [`DEFAULT_CONNECT_HOOK_TIMEOUT`]). The listener deregisters the
/// profile from that ATM and closes its websocket, emits `Disconnected` with
/// the error, and its [`RestartPolicy`](crate::RestartPolicy) decides whether
/// it tries again (by default it does, with backoff); a policy that gives up
/// leaves the listener [`Failed`](crate::ListenerState::Failed). A listener
/// therefore never receives on an ATM its hook did not configure. Shutdown or
/// `remove_listener` while the hook runs aborts the hook and closes the
/// websocket the same way.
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

/// Default for [`AffinidiMessageServiceBuilder::on_connect_timeout`](crate::AffinidiMessageServiceBuilder::on_connect_timeout):
/// how long a hook may run before its connect attempt fails.
///
/// A hook that never returns would otherwise hold its listener in
/// `Connecting` for good, with a websocket open that nothing reads, so there
/// is a deadline by default. One minute is long enough for a hook that fetches
/// keys from a remote store, and matches the default `handler_timeout`.
pub const DEFAULT_CONNECT_HOOK_TIMEOUT: Duration = Duration::from_secs(60);

/// A service's hook and its deadline, as handed to each listener.
#[derive(Clone)]
pub(crate) struct OnConnect {
    pub(crate) hook: Arc<dyn ConnectHook>,
    pub(crate) timeout: Duration,
}

/// Run the hook on `ctx` under its deadline, turning a panic or an expired
/// deadline into an error. The hook runs as its own task so a panic cannot
/// unwind through the listener; dropping the `JoinSet` aborts the task, both
/// at the deadline and when this future is dropped (shutdown during connect).
pub(crate) async fn run_hook(
    on_connect: OnConnect,
    ctx: ConnectContext,
) -> Result<(), DIDCommServiceError> {
    let listener_id = ctx.listener_id.clone();
    let hook = on_connect.hook;
    let mut task = tokio::task::JoinSet::new();
    task.spawn(async move { hook.on_connect(ctx).await });
    let outcome = match tokio::time::timeout(on_connect.timeout, task.join_next()).await {
        Err(elapsed) => Err(DIDCommServiceError::Timeout(elapsed)),
        Ok(Some(Ok(result))) => result,
        Ok(Some(Err(e))) => Err(DIDCommServiceError::Internal(if e.is_panic() {
            "the on-connect hook panicked".into()
        } else {
            "the on-connect hook was cancelled".into()
        })),
        // `join_next` answers `None` only for an empty set, and the hook's
        // task was spawned just above.
        Ok(None) => Err(DIDCommServiceError::Internal(
            "the on-connect hook did not run".into(),
        )),
    };
    outcome.map_err(|source| DIDCommServiceError::ConnectHook {
        listener_id,
        source: Box::new(source),
    })
}
