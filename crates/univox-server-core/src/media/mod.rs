//! Media routing layer (`VoiceRouter` for low-latency audio and `RtmpManager`
//! for per-channel RTMP 1.0 streaming).

pub mod rtmp;
pub mod voice;

pub use rtmp::{
    RtmpManager, RtmpPlayTicket, RtmpPublishTicket, RtmpStoppedInfo, RtmpStreamInfo,
};
pub use voice::{
    ChannelVoiceMeta, OutboundVoiceFrame, VoicePeerSnapshot, VoiceRouter, VoiceTarget,
};
