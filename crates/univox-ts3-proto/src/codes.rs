//! TeamSpeak 3 standard error codes and disconnect/move reason identifiers
//! (see `reference/tsdeclarations/Errors.csv` and `Enums.toml`).

/// TS3 command `error id=...` status codes.
pub struct Ts3Error;

impl Ts3Error {
    pub const OK: i32 = 0;
    pub const UNDEFINED: i32 = 1;
    pub const NOT_IMPLEMENTED: i32 = 2;
    pub const COMMAND_NOT_FOUND: i32 = 256;
    pub const CLIENT_INVALID_ID: i32 = 512;
    pub const CLIENT_NICKNAME_INUSE: i32 = 513;
    pub const CLIENT_PROTOCOL_LIMIT_REACHED: i32 = 515;
    pub const CLIENT_ALREADY_SUBSCRIBED: i32 = 517;
    pub const CLIENT_COULD_NOT_VALIDATE_IDENTITY: i32 = 519;
    pub const CLIENT_INVALID_PASSWORD: i32 = 520;
    pub const CLIENT_TOO_MANY_CLONES: i32 = 521;
    pub const CLIENT_IS_FLOODING: i32 = 524;
    pub const CLIENT_NOT_SUBSCRIBED: i32 = 528;
    pub const CHANNEL_INVALID_ID: i32 = 768;
    pub const CHANNEL_PROTOCOL_LIMIT_REACHED: i32 = 769;
    pub const CHANNEL_ALREADY_IN: i32 = 770;
    pub const CHANNEL_NAME_INUSE: i32 = 771;
    pub const CHANNEL_NOT_EMPTY: i32 = 772;
    pub const CHANNEL_CANNOT_DELETE_DEFAULT: i32 = 773;
    pub const CHANNEL_DEFAULT_REQUIRE_PERMANENT: i32 = 774;
    pub const CHANNEL_INVALID_FLAGS: i32 = 775;
    pub const CHANNEL_PARENT_NOT_PERMANENT: i32 = 776;
    pub const CHANNEL_MAXCLIENTS_REACHED: i32 = 777;
    pub const SERVER_INVALID_ID: i32 = 1024;
    pub const DATABASE_EMPTY_RESULT_SET: i32 = 1281;
    pub const PARAMETER_INVALID: i32 = 1538;
    pub const FILE_NOT_FOUND: i32 = 2051;
    pub const FILE_INVALID_PATH: i32 = 2054;
    pub const INSUFFICIENT_CLIENT_PERMISSIONS: i32 = 2568;
    pub const BAN_ACTIVE: i32 = 3329;
    pub const RTMP_CHANNEL_STREAM_ALREADY_ACTIVE: i32 = 4096;
    pub const RTMP_STREAM_NOT_FOUND: i32 = 4097;
    pub const RTMP_INVALID_PASSWORD: i32 = 4098;
    pub const RTMP_NOT_ENABLED: i32 = 4099;
    pub const RTMP_NOT_IN_CHANNEL: i32 = 4100;

    pub fn message(code: i32) -> &'static str {
        match code {
            Self::OK => "ok",
            Self::UNDEFINED => "undefined error",
            Self::NOT_IMPLEMENTED => "not implemented",
            Self::COMMAND_NOT_FOUND => "command not found",
            Self::CLIENT_INVALID_ID => "invalid clientID",
            Self::CLIENT_NICKNAME_INUSE => "nickname is already in use",
            Self::CLIENT_PROTOCOL_LIMIT_REACHED => "max clients protocol limit reached",
            Self::CLIENT_ALREADY_SUBSCRIBED => "already subscribed",
            Self::CLIENT_COULD_NOT_VALIDATE_IDENTITY => "could not validate client identity",
            Self::CLIENT_INVALID_PASSWORD => "invalid loginname or password",
            Self::CLIENT_TOO_MANY_CLONES => "too many clones already connected",
            Self::CLIENT_IS_FLOODING => "client is flooding",
            Self::CLIENT_NOT_SUBSCRIBED => "client is not subscribed to the channel",
            Self::CHANNEL_INVALID_ID => "invalid channelID",
            Self::CHANNEL_PROTOCOL_LIMIT_REACHED => "max channels protocol limit reached",
            Self::CHANNEL_ALREADY_IN => "already member of channel",
            Self::CHANNEL_NAME_INUSE => "channel name is already in use",
            Self::CHANNEL_NOT_EMPTY => "channel not empty",
            Self::CHANNEL_CANNOT_DELETE_DEFAULT => "can not delete default channel",
            Self::CHANNEL_DEFAULT_REQUIRE_PERMANENT => "default channel requires permanent",
            Self::CHANNEL_INVALID_FLAGS => "invalid channel flags",
            Self::CHANNEL_PARENT_NOT_PERMANENT => "permanent channel can not be child of non permanent channel",
            Self::CHANNEL_MAXCLIENTS_REACHED => "channel maxclient reached",
            Self::DATABASE_EMPTY_RESULT_SET => "database empty result set",
            Self::PARAMETER_INVALID => "invalid parameter",
            Self::FILE_NOT_FOUND => "file not found",
            Self::FILE_INVALID_PATH => "invalid file path",
            Self::INSUFFICIENT_CLIENT_PERMISSIONS => "insufficient client permissions",
            Self::BAN_ACTIVE => "you are banned temporarily",
            Self::RTMP_CHANNEL_STREAM_ALREADY_ACTIVE => "channel already has an active rtmp stream",
            Self::RTMP_STREAM_NOT_FOUND => "no active rtmp stream in channel",
            Self::RTMP_INVALID_PASSWORD => "invalid rtmp stream password",
            Self::RTMP_NOT_ENABLED => "rtmp streaming is not enabled",
            Self::RTMP_NOT_IN_CHANNEL => "you must be in the target channel for rtmp stream operations",
            _ => "error",
        }
    }
}

/// TS3 `reasonid` values for `notifyclientleftview` / `notifyclientmoved`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ReasonId {
    LeftView = 0,
    Moved = 1,
    Unsubscribed = 2,
    Timeout = 3,
    ChannelKick = 4,
    ServerKick = 5,
    Banned = 6,
    ServerStop = 7,
    Quit = 8,
    ServerShutdown = 11,
}

impl ReasonId {
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0 => Self::LeftView,
            1 => Self::Moved,
            2 => Self::Unsubscribed,
            3 => Self::Timeout,
            4 => Self::ChannelKick,
            5 => Self::ServerKick,
            6 => Self::Banned,
            7 => Self::ServerStop,
            8 => Self::Quit,
            11 => Self::ServerShutdown,
            _ => return None,
        })
    }
}
