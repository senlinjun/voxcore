pub mod codes;
pub mod command;
pub mod crypto;
pub mod error;
pub mod identity;
pub mod keys;
pub mod license;
pub mod packet;
pub mod puzzle;

pub use codes::{ReasonId, Ts3Error};
pub use command::{hash_password, Command, Row, RowExt};
pub use crypto::{
    compress_command, compute_iv_mac, compute_iv_mac_legacy, compute_iv_mac_server,
    compute_p256_shared_secret, decrypt, decrypt_fake, decompress_command, encrypt, encrypt_fake,
    hash_cash, new_key_cache, should_encrypt, KeyCache, ROOT_KEY,
};
pub use error::{Error, Result};
pub use identity::Identity;
pub use keys::{EccKeyPrivP256, EccKeyPubP256};
pub use license::{LicenseChainBuilder, Licenses, SignedLicenseChain, LICENSE_TIMESTAMP_OFFSET};
pub use packet::{
    build_packet, build_s2c_init1, build_s2c_init127, build_s2c_init3, build_s2c_voice,
    parse_c2s_init_full, parse_s2c_init, parse_voice, C2SInitData, CodecType, Direction, Flags,
    Header, PacketType, S2CInitData, VoiceData, C2S_HEADER_LEN, CODEC_OPUS_VOICE, INIT_PACKET_ID,
    MAX_COMMAND_DATA, MAX_FRAGMENTS_LENGTH, MAX_S2C_COMMAND_DATA, MAX_UDP_PACKET_LENGTH,
    PACKET_TYPE_COUNT, S2C_HEADER_LEN,
};
pub use puzzle::RsaPuzzleEngine;
