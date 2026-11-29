//! Bounded, replaceable framebuffer delivery for RDP sessions.
//!
//! Each connection generation gets one [`FrameSlot`]. Producers replace the
//! pending frame instead of enqueueing a full desktop allocation per update, and
//! at most one wake notification is outstanding for that slot. The UI drains the
//! slot when it is ready to paint; state transitions and certificate prompts keep
//! using the reliable event channel directly.

use std::sync::{Arc, Mutex};

use super::client::FrameBuffer;

/// Result of publishing one graphics update into a slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FramePublish {
    /// The caller must send one wake notification for this slot.
    Wake,
    /// A wake notification is already queued; the pending frame was replaced.
    Replaced,
    /// The generation ended (disconnect or replacement); the update was dropped.
    Rejected,
}

#[derive(Debug, Default)]
struct SlotState {
    pending: Option<Arc<FrameBuffer>>,
    wake_queued: bool,
    closed: bool,
}

/// The single pending framebuffer for one connection generation.
#[derive(Debug, Default)]
pub struct FrameSlot {
    state: Mutex<SlotState>,
}

impl FrameSlot {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, SlotState> {
        // A panic while holding this short-lived state lock must not stop the
        // session from delivering its next frame.
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Publish the decoder's current image, reusing the pending allocation when
    /// it is uniquely owned and the desktop size has not changed.
    pub fn publish_from(&self, width: u16, height: u16, rgba: &[u8]) -> FramePublish {
        let expected = usize::from(width)
            .saturating_mul(usize::from(height))
            .saturating_mul(4);
        if rgba.len() < expected {
            debug_assert!(false, "framebuffer shorter than {width}x{height} RGBA");
            return FramePublish::Rejected;
        }

        let mut state = self.lock();
        if state.closed {
            return FramePublish::Rejected;
        }

        let reusable = state
            .pending
            .as_mut()
            .and_then(Arc::get_mut)
            .filter(|frame| {
                frame.width == width
                    && frame.height == height
                    && frame.rgba.len() == expected
            });
        match reusable {
            Some(frame) => frame.rgba.copy_from_slice(&rgba[..expected]),
            None => {
                state.pending = Some(Arc::new(FrameBuffer {
                    width,
                    height,
                    rgba: rgba[..expected].to_vec(),
                }));
            }
        }

        if state.wake_queued {
            FramePublish::Replaced
        } else {
            state.wake_queued = true;
            FramePublish::Wake
        }
    }

    /// Take the newest pending frame and rearm the slot for the next update.
    ///
    /// Rearming under the same lock makes a frame arriving during a UI drain
    /// observable: the producer sees `wake_queued == false` and sends a fresh
    /// wake notification.
    pub fn take(&self) -> Option<Arc<FrameBuffer>> {
        let mut state = self.lock();
        let frame = state.pending.take();
        state.wake_queued = false;
        frame
    }

    /// Release the pending frame but keep the slot open for the next connection of the same
    /// generation (for example an in-place size reconnect).
    pub fn clear_pending(&self) {
        let mut state = self.lock();
        if !state.closed {
            state.pending = None;
            state.wake_queued = false;
        }
    }

    /// Release the pending frame and reject any late update for this generation.
    pub fn close(&self) {
        let mut state = self.lock();
        state.closed = true;
        state.pending = None;
        state.wake_queued = false;
    }

    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.lock().closed
    }

    #[cfg(test)]
    #[must_use]
    pub fn has_pending(&self) -> bool {
        self.lock().pending.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(width: u16, height: u16, seed: u8) -> Vec<u8> {
        vec![seed; usize::from(width) * usize::from(height) * 4]
    }

    #[test]
    fn floods_replace_the_pending_frame_and_keep_one_wakeup_per_slot() {
        let slot = FrameSlot::new();
        let mut wakes = 0;
        for value in 0..100_u8 {
            if slot.publish_from(800, 600, &frame(800, 600, value)) == FramePublish::Wake {
                wakes += 1;
            }
        }
        assert_eq!(wakes, 1, "only the first update needs a wake notification");
        assert!(slot.has_pending());
        let newest = slot.take().expect("latest frame is pending");
        assert_eq!(newest.rgba[0], 99);
        assert!(!slot.has_pending());
    }

    #[test]
    fn a_frame_arriving_during_a_drain_rearms_the_slot() {
        let slot = FrameSlot::new();
        assert_eq!(slot.publish_from(2, 1, &frame(2, 1, 1)), FramePublish::Wake);
        let drained = slot.take().expect("first frame");
        assert_eq!(drained.rgba[0], 1);

        // The producer runs while the UI renders the frame it just drained.
        assert_eq!(slot.publish_from(2, 1, &frame(2, 1, 2)), FramePublish::Wake);
        assert_eq!(slot.publish_from(2, 1, &frame(2, 1, 3)), FramePublish::Replaced);
        assert_eq!(slot.take().expect("latest frame").rgba[0], 3);
    }

    #[test]
    fn clearing_pending_releases_an_obsolete_size_but_keeps_the_generation_open() {
        let slot = FrameSlot::new();
        assert_eq!(slot.publish_from(2, 1, &frame(2, 1, 1)), FramePublish::Wake);
        slot.clear_pending();
        assert!(!slot.has_pending());
        assert!(!slot.is_closed());
        // The reconnect's first frame rearms the same slot.
        assert_eq!(slot.publish_from(4, 2, &frame(4, 2, 2)), FramePublish::Wake);
        assert_eq!(slot.take().expect("resized frame").rgba[0], 2);
    }

    #[test]
    fn close_releases_the_pending_frame_and_rejects_late_updates() {
        let slot = FrameSlot::new();
        assert_eq!(slot.publish_from(2, 1, &frame(2, 1, 1)), FramePublish::Wake);
        slot.close();
        assert!(slot.is_closed());
        assert!(!slot.has_pending());
        assert!(slot.take().is_none());
        assert_eq!(slot.publish_from(2, 1, &frame(2, 1, 2)), FramePublish::Rejected);
    }

    #[test]
    fn size_changes_replace_the_buffer_instead_of_growing_the_slot() {
        let slot = FrameSlot::new();
        assert_eq!(slot.publish_from(2, 1, &frame(2, 1, 1)), FramePublish::Wake);
        assert_eq!(slot.publish_from(4, 2, &frame(4, 2, 2)), FramePublish::Replaced);
        let newest = slot.take().expect("resized frame");
        assert_eq!((newest.width, newest.height), (4, 2));
        assert_eq!(newest.rgba.len(), 4 * 2 * 4);
        assert_eq!(newest.rgba[0], 2);
    }
}