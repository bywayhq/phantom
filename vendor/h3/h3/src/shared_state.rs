//! This module represents the shared state of the h3 connection

use std::{
    sync::{atomic::AtomicBool, Mutex, OnceLock, RwLock},
    time::{Duration, Instant},
};

use futures_util::task::AtomicWaker;
use tokio::sync::watch;

use crate::{config::Settings, error::internal_error::ErrorOrigin};

#[derive(Debug)]
/// This struct represents the shared state of the h3 connection and the stream structs
pub struct SharedState {
    /// The settings, sent by the peer
    settings: RwLock<Settings>,
    /// The connection error
    connection_error: OnceLock<ErrorOrigin>,
    /// The connection is closing
    closing: AtomicBool,
    /// Waker for the connection
    waker: AtomicWaker,
    ignored_frames: Mutex<Option<IgnoredFrames>>,
    /// Becomes true once peer SETTINGS are known, from ALPS or the control
    /// stream. Connection errors also notify receivers so waiters observe them.
    peer_settings_ready: watch::Sender<bool>,
}

impl Default for SharedState {
    fn default() -> Self {
        Self {
            settings: RwLock::new(Settings::default()),
            connection_error: OnceLock::new(),
            closing: AtomicBool::new(false),
            waker: AtomicWaker::new(),
            ignored_frames: Mutex::new(None),
            peer_settings_ready: watch::channel(false).0,
        }
    }
}

#[derive(Debug)]
struct IgnoredFrames {
    start: Instant,
    bytes: u64,
    frames: u32,
}

impl SharedState {
    /// Charge the advertised payload when its header arrives, across all frame streams.
    /// Counting frames also limits the cost of processing empty frames.
    pub(crate) fn allow_ignored_frame(&self, len: u64) -> bool {
        let mut window = self.ignored_frames.lock().unwrap();
        IgnoredFrames::allow(&mut window, len, Instant::now())
    }
}

impl IgnoredFrames {
    fn allow(window: &mut Option<Self>, len: u64, now: Instant) -> bool {
        //= https://www.rfc-editor.org/rfc/rfc9114#section-10.5
        //# Implementations SHOULD track the use of these features and set limits on their use.
        const WINDOW: Duration = Duration::from_secs(1);
        const MAX_BYTES: u64 = 16 * 1024 * 1024;
        const MAX_FRAMES: u32 = 4096;

        let usage = window.get_or_insert(IgnoredFrames {
            start: now,
            bytes: 0,
            frames: 0,
        });
        if now.duration_since(usage.start) >= WINDOW {
            *usage = IgnoredFrames {
                start: now,
                bytes: 0,
                frames: 0,
            };
        }

        if len > MAX_BYTES - usage.bytes || usage.frames == MAX_FRAMES {
            return false;
        }
        usage.bytes += len;
        usage.frames += 1;
        true
    }
}

impl ConnectionState for SharedState {
    fn shared_state(&self) -> &SharedState {
        self
    }
}

/// This trait can be implemented for all types which have a shared state
pub trait ConnectionState {
    /// Get the shared state
    fn shared_state(&self) -> &SharedState;
    /// Get the connection error if the connection is in error state because of another task
    ///
    /// Return the error as an Err variant if it is set in order to allow using ? in the calling function
    fn get_conn_error(&self) -> Option<ErrorOrigin> {
        self.shared_state().connection_error.get().cloned()
    }

    /// tries to set the connection error
    fn set_conn_error(&self, error: ErrorOrigin) -> ErrorOrigin {
        let err = self
            .shared_state()
            .connection_error
            .get_or_init(move || error)
            .clone();
        self.shared_state()
            .peer_settings_ready
            .send_modify(|_ready| {});
        err
    }

    /// set the connection error and wake the connection
    fn set_conn_error_and_wake<T: Into<ErrorOrigin>>(&self, error: T) -> ErrorOrigin {
        let err = self.set_conn_error(error.into());
        self.waker().wake();
        err
    }

    /// Get the settings
    fn settings(&self) -> Settings {
        //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.4.2
        //# Each endpoint SHOULD use
        //# these initial values to send messages before the peer's SETTINGS
        //# frame has arrived, as packets carrying the settings can be lost or
        //# delayed.
        *self
            .shared_state()
            .settings
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    /// Set the connection to closing
    fn set_closing(&self) {
        self.shared_state()
            .closing
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }
    /// Check if the connection is closing
    fn is_closing(&self) -> bool {
        self.shared_state()
            .closing
            .load(std::sync::atomic::Ordering::Relaxed)
    }
    /// Set the settings
    fn set_settings(&self, settings: Settings) {
        *self
            .shared_state()
            .settings
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = settings;
    }

    /// Returns the waker for the connection
    fn waker(&self) -> &AtomicWaker {
        &self.shared_state().waker
    }

    /// Records that the peer's SETTINGS are known and wakes every waiter
    fn mark_peer_settings_ready(&self) {
        self.shared_state().peer_settings_ready.send_replace(true);
    }

    /// Subscribes to the peer-SETTINGS readiness signal
    fn subscribe_peer_settings_ready(&self) -> watch::Receiver<bool> {
        self.shared_state().peer_settings_ready.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_frames_exhaust_budget_until_next_window() {
        //= https://www.rfc-editor.org/rfc/rfc9114#section-10.5
        //= type=test
        //# Implementations SHOULD track the use of these features and set limits on their use.
        let mut window = None;
        let start = Instant::now();

        // Exhaust the count without consuming any of the byte budget.
        for _ in 0..4096 {
            assert!(IgnoredFrames::allow(&mut window, 0, start));
        }

        let before_reset = start + Duration::from_millis(999);
        assert!(!IgnoredFrames::allow(&mut window, 0, before_reset));

        let next_window = start + Duration::from_secs(1);
        for _ in 0..4096 {
            assert!(IgnoredFrames::allow(&mut window, 0, next_window));
        }
        assert!(!IgnoredFrames::allow(&mut window, 0, next_window));
    }
}
