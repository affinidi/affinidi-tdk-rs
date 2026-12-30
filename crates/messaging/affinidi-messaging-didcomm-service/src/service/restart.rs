use std::sync::Arc;
use std::time::Duration;

use tracing::{debug, error, info, warn};

use crate::config::{RestartPolicy, RetryConfig};

use super::ListenerEvent;
use super::listener::Listener;

enum ShouldRestart {
    Yes(Duration),
    Stop,
}

fn should_restart(policy: &RestartPolicy, count: u32, was_success: bool) -> ShouldRestart {
    match policy {
        RestartPolicy::Never => ShouldRestart::Stop,
        RestartPolicy::OnFailure {
            max_retries,
            backoff,
        } => {
            if was_success {
                return ShouldRestart::Stop;
            }
            if let Some(max) = max_retries
                && count > *max
            {
                return ShouldRestart::Stop;
            }
            ShouldRestart::Yes(calculate_backoff(count, backoff))
        }
        RestartPolicy::Always { backoff } => ShouldRestart::Yes(calculate_backoff(count, backoff)),
    }
}

impl Listener {
    /// Run the listener until shutdown or until its restart policy gives up.
    /// `failed` is set when it gives up after a failure, so the service can
    /// report [`ListenerState::Failed`](crate::ListenerState::Failed) rather
    /// than `Stopped`.
    pub(crate) async fn run_with_restart(
        &mut self,
        restart_count: Arc<std::sync::atomic::AtomicU32>,
        failed: Arc<std::sync::atomic::AtomicBool>,
    ) {
        let alias = self.config.profile.alias.clone();
        let restart_policy = self.config.restart_policy.clone();

        let listener_id = self.config.id.clone();
        let shutdown = self.shutdown.clone();

        loop {
            if shutdown.is_cancelled() {
                debug!(profile = %alias, "Listener shutting down before connect attempt");
                let _ = self.events_tx.send(ListenerEvent::Disconnected {
                    listener_id: listener_id.clone(),
                    error: None,
                });
                break;
            }

            let connect_res = tokio::select! {
                res = self.connect() => res,
                _ = shutdown.cancelled() => {
                    debug!(profile = %alias, "Connect aborted by shutdown");
                    let _ = self.events_tx.send(ListenerEvent::Disconnected {
                        listener_id: listener_id.clone(),
                        error: None,
                    });
                    break;
                }
            };

            let was_success = match connect_res {
                Err(e) => {
                    warn!(profile = %alias, error = %e, "Failed to connect");
                    let _ = self.events_tx.send(ListenerEvent::Disconnected {
                        listener_id: listener_id.clone(),
                        error: Some(e.to_string()),
                    });
                    false
                }
                Ok(()) => {
                    #[cfg(test)]
                    let result = match self.test_seam.clone() {
                        Some(seam) => seam.listen().await,
                        None => self.listen().await,
                    };
                    #[cfg(not(test))]
                    let result = self.listen().await;

                    if self.shutdown.is_cancelled() {
                        debug!(profile = %alias, "Listener shutting down");
                        let _ = self.events_tx.send(ListenerEvent::Disconnected {
                            listener_id: listener_id.clone(),
                            error: None,
                        });
                        break;
                    }

                    if let Err(ref e) = result {
                        warn!(profile = %alias, error = %e, "Listener failed");
                        let _ = self.events_tx.send(ListenerEvent::Disconnected {
                            listener_id: listener_id.clone(),
                            error: Some(e.to_string()),
                        });
                    }

                    result.is_ok()
                }
            };

            let count = restart_count.fetch_add(1, std::sync::atomic::Ordering::AcqRel) + 1;

            match should_restart(&restart_policy, count, was_success) {
                ShouldRestart::Yes(delay) => {
                    info!(profile = %alias, attempt = count, backoff = ?delay, "Restarting");
                    let _ = self.events_tx.send(ListenerEvent::Restarting {
                        listener_id: listener_id.clone(),
                        attempt: count,
                        delay,
                    });
                    tokio::select! {
                        _ = tokio::time::sleep(delay) => {}
                        _ = shutdown.cancelled() => {
                            debug!(profile = %alias, "Restart backoff aborted by shutdown");
                            break;
                        }
                    }
                }
                ShouldRestart::Stop => {
                    if !was_success {
                        failed.store(true, std::sync::atomic::Ordering::Release);
                    }
                    if !was_success
                        && let RestartPolicy::OnFailure {
                            max_retries: Some(max),
                            ..
                        } = &restart_policy
                    {
                        error!(profile = %alias, max_retries = max, "Exceeded max retries, stopping");
                    }
                    break;
                }
            }
        }

        // The websocket transport runs as an independent spawned task with its
        // own auto-reconnect loop, and there is no `Drop` that stops it —
        // dropping this listener's `ATM`/profile leaves that task alive. On the
        // reconnect path `connect()` already tears the old socket down before
        // opening a new one; the terminal-exit path (shutdown, `Never`, or
        // exhausted `OnFailure` retries) must do the same. Without this, an
        // in-process service teardown (e.g. a soft restart, where the process
        // keeps running) orphans the websocket: it keeps reconnecting to the
        // mediator while the freshly-started service opens a second channel
        // for the same DID, triggering an endless `w.websocket.duplicate-channel`
        // flood. `stop_websocket` is a no-op if the socket is already stopped.
        // This also closes the websocket of a connect that shutdown cancelled,
        // while it was being opened or while its on-connect hook ran: `connect`
        // keeps the profile on the listener before it opens the websocket.
        if let Ok(profile) = self.profile().cloned() {
            self.stop_transport(&profile).await;
        }
        // Whatever the exit, nothing can be sent through this listener now.
        let _ = self.connection_tx.send(None);
    }
}

fn calculate_backoff(attempt: u32, config: &RetryConfig) -> Duration {
    let delay_secs = config
        .initial_delay_secs
        .saturating_mul(2u64.saturating_pow(attempt.saturating_sub(1)))
        .min(config.max_delay_secs);
    Duration::from_secs(delay_secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(initial: u64, max: u64) -> RetryConfig {
        RetryConfig {
            initial_delay_secs: initial,
            max_delay_secs: max,
        }
    }

    #[test]
    fn first_attempt_uses_initial_delay() {
        let d = calculate_backoff(1, &cfg(2, 60));
        assert_eq!(d, Duration::from_secs(2));
    }

    #[test]
    fn second_attempt_doubles() {
        let d = calculate_backoff(2, &cfg(2, 60));
        assert_eq!(d, Duration::from_secs(4));
    }

    #[test]
    fn third_attempt_quadruples() {
        let d = calculate_backoff(3, &cfg(2, 60));
        assert_eq!(d, Duration::from_secs(8));
    }

    #[test]
    fn capped_at_max_delay() {
        let d = calculate_backoff(10, &cfg(2, 30));
        assert_eq!(d, Duration::from_secs(30));
    }

    #[test]
    fn attempt_zero_same_as_first() {
        let d = calculate_backoff(0, &cfg(5, 120));
        assert_eq!(d, Duration::from_secs(5));
    }

    #[test]
    fn large_attempt_saturates_not_panics() {
        let d = calculate_backoff(u32::MAX, &cfg(2, 60));
        assert_eq!(d, Duration::from_secs(60));
    }

    #[test]
    fn default_retry_config_values() {
        let c = RetryConfig::default();
        assert_eq!(c.initial_delay_secs, 2);
        assert_eq!(c.max_delay_secs, 60);
    }
}
