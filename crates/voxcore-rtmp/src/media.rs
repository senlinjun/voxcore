//! Per-stream RTMP media broadcast hub with sequence header & metadata caching
//! plus instantaneous force-cancel signaling.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use bytes::Bytes;
use tokio::sync::{broadcast, watch};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaKind {
    Metadata,
    Audio,
    Video,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtmpMediaFrame {
    pub kind: MediaKind,
    pub timestamp: u32,
    pub payload: Bytes,
}

#[derive(Debug, Default, Clone)]
pub struct StreamHeaderCache {
    pub metadata: Option<Arc<RtmpMediaFrame>>,
    pub video_seq_header: Option<Arc<RtmpMediaFrame>>,
    pub audio_seq_header: Option<Arc<RtmpMediaFrame>>,
}

pub struct StreamHub {
    tx: broadcast::Sender<Arc<RtmpMediaFrame>>,
    headers: RwLock<StreamHeaderCache>,
    viewers: AtomicUsize,
    cancel_tx: watch::Sender<Option<String>>,
}

impl StreamHub {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(512);
        let (cancel_tx, _) = watch::channel(None);
        Self {
            tx,
            headers: RwLock::new(StreamHeaderCache::default()),
            viewers: AtomicUsize::new(0),
            cancel_tx,
        }
    }

    pub fn publish_frame(&self, frame: RtmpMediaFrame) {
        let frame = Arc::new(frame);
        match frame.kind {
            MediaKind::Metadata => {
                self.headers.write().unwrap().metadata = Some(Arc::clone(&frame));
            }
            MediaKind::Video => {
                let p = &frame.payload;
                let is_avc_seq = p.len() >= 2 && (p[0] & 0x0F) == 7 && p[1] == 0;
                let is_ex_seq = p.len() >= 5 && (p[0] & 0x80) != 0 && (p[0] & 0x0F) == 0;
                if is_avc_seq || is_ex_seq {
                    self.headers.write().unwrap().video_seq_header = Some(Arc::clone(&frame));
                }
            }
            MediaKind::Audio => {
                let p = &frame.payload;
                if p.len() >= 2 && (p[0] >> 4) == 10 && p[1] == 0 {
                    self.headers.write().unwrap().audio_seq_header = Some(Arc::clone(&frame));
                }
            }
        }
        let _ = self.tx.send(frame);
    }

    pub fn subscribe(
        &self,
    ) -> (
        StreamHeaderCache,
        broadcast::Receiver<Arc<RtmpMediaFrame>>,
        watch::Receiver<Option<String>>,
    ) {
        let rx = self.tx.subscribe();
        let headers = self.headers.read().unwrap().clone();
        let cancel_rx = self.cancel_tx.subscribe();
        (headers, rx, cancel_rx)
    }

    pub fn subscribe_cancel(&self) -> watch::Receiver<Option<String>> {
        self.cancel_tx.subscribe()
    }

    pub fn cancel(&self, reason: impl Into<String>) {
        let _ = self.cancel_tx.send_replace(Some(reason.into()));
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel_tx.borrow().is_some()
    }

    pub fn inc_viewers(&self) -> usize {
        self.viewers.fetch_add(1, Ordering::Relaxed) + 1
    }

    pub fn dec_viewers(&self) -> usize {
        self.viewers
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(1))
            })
            .unwrap_or(0)
            .saturating_sub(1)
    }

    pub fn viewer_count(&self) -> usize {
        self.viewers.load(Ordering::Relaxed)
    }
}

impl Default for StreamHub {
    fn default() -> Self {
        Self::new()
    }
}
