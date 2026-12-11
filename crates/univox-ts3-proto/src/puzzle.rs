//! Stateless TS3 RSA proof-of-work puzzle engine (`Init0..Init4`).
//!
//! Uses a trapdoor `n = p * q` (512-bit) and HMAC-authenticated cookies in
//! `random1` and `random2` so the server allocates zero per-peer state before
//! `Init4` verifies `y == x^(2^level) mod n`.

use hmac::{Hmac, Mac};
use num_bigint_dig::BigUint;
use rand::RngCore;
use sha2::Sha256;

use crate::error::{Error, Result};

type HmacSha256 = Hmac<Sha256>;

const COOKIE_WINDOW_INIT2_SECS: u64 = 60;
const COOKIE_WINDOW_INIT4_SECS: u64 = 120;

/// Stateless RSA puzzle generator and verifier.
pub struct RsaPuzzleEngine {
    n: BigUint,
    n_bytes: [u8; 64],
    exp_fast: BigUint,
    level: u32,
    hmac_secret: [u8; 32],
}

impl std::fmt::Debug for RsaPuzzleEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RsaPuzzleEngine")
            .field("level", &self.level)
            .finish()
    }
}

impl RsaPuzzleEngine {
    /// Create a fresh 512-bit RSA puzzle trapdoor for the given difficulty
    /// `level` (number of squarings the client must perform).
    pub fn new(level: u32) -> Self {
        let p = generate_256bit_prime();
        let mut q = generate_256bit_prime();
        while q == p {
            q = generate_256bit_prime();
        }
        let n = &p * &q;
        let phi = (&p - 1u32) * (&q - 1u32);
        let exp_fast = BigUint::from(2u32).modpow(&BigUint::from(level), &phi);
        let mut n_bytes = [0u8; 64];
        copy_be_padded(&n, &mut n_bytes);
        let mut hmac_secret = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut hmac_secret);
        Self {
            n,
            n_bytes,
            exp_fast,
            level,
            hmac_secret,
        }
    }

    pub fn level(&self) -> u32 {
        self.level
    }

    pub fn n_bytes(&self) -> &[u8; 64] {
        &self.n_bytes
    }

    /// Issue `(random1, random0_r)` for an `Init1` reply to `Init0`.
    pub fn issue_init1(&self, peer_key: &[u8], random0: &[u8; 4], now_secs: u64) -> ([u8; 16], [u8; 4]) {
        let random0_r = [random0[3], random0[2], random0[1], random0[0]];
        let mut random1 = [0u8; 16];
        random1[..8].copy_from_slice(&now_secs.to_be_bytes());
        let tag = self.hmac_init1(peer_key, &random0_r, now_secs);
        random1[8..16].copy_from_slice(&tag[..8]);
        (random1, random0_r)
    }

    /// Verify `Init2` cookie and issue `(x, n, level, random2)` for `Init3`.
    /// Returns `None` if the cookie is invalid or expired (caller sends `Init127`).
    pub fn verify_init2_and_issue_init3(
        &self,
        peer_key: &[u8],
        random1: &[u8; 16],
        random0_r: &[u8; 4],
        now_secs: u64,
    ) -> Option<([u8; 64], [u8; 64], u32, [u8; 100])> {
        let ts = u64::from_be_bytes(random1[..8].try_into().unwrap());
        if now_secs < ts || now_secs - ts > COOKIE_WINDOW_INIT2_SECS {
            return None;
        }
        let expected = self.hmac_init1(peer_key, random0_r, ts);
        if !ct_eq(&random1[8..16], &expected[..8]) {
            return None;
        }

        let mut x = [0u8; 64];
        rand::thread_rng().fill_bytes(&mut x);
        // Guarantee x < n (n has bit 510 or 511 set because p, q >= 2^255).
        x[0] = 0;

        let mut random2 = [0u8; 100];
        random2[..8].copy_from_slice(&now_secs.to_be_bytes());
        let tag = self.hmac_init3(peer_key, &x, &self.n_bytes, self.level, now_secs);
        random2[8..40].copy_from_slice(&tag);
        rand::thread_rng().fill_bytes(&mut random2[40..]);

        Some((x, self.n_bytes, self.level, random2))
    }

    /// Verify `Init4` cookie and proof-of-work solution `y == x^(2^level) mod n`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_init4(
        &self,
        peer_key: &[u8],
        x: &[u8; 64],
        n: &[u8; 64],
        level: u32,
        random2: &[u8; 100],
        y: &[u8; 64],
        now_secs: u64,
    ) -> Result<()> {
        if n != &self.n_bytes || level != self.level {
            return Err(Error::Crypto("puzzle parameters mismatch".into()));
        }
        let ts = u64::from_be_bytes(random2[..8].try_into().unwrap());
        if now_secs < ts || now_secs - ts > COOKIE_WINDOW_INIT4_SECS {
            return Err(Error::Crypto("puzzle cookie expired".into()));
        }
        let expected_tag = self.hmac_init3(peer_key, x, n, level, ts);
        if !ct_eq(&random2[8..40], &expected_tag) {
            return Err(Error::Crypto("puzzle cookie invalid".into()));
        }

        let xi = BigUint::from_bytes_be(x);
        let expected_y = xi.modpow(&self.exp_fast, &self.n);
        let mut expected_bytes = [0u8; 64];
        copy_be_padded(&expected_y, &mut expected_bytes);
        if !ct_eq(&expected_bytes, y) {
            return Err(Error::Crypto("puzzle solution incorrect".into()));
        }
        Ok(())
    }

    fn hmac_init1(&self, peer_key: &[u8], random0_r: &[u8; 4], ts: u64) -> [u8; 32] {
        let mut mac = HmacSha256::new_from_slice(&self.hmac_secret).unwrap();
        mac.update(b"init1");
        mac.update(peer_key);
        mac.update(random0_r);
        mac.update(&ts.to_be_bytes());
        mac.finalize().into_bytes().into()
    }

    fn hmac_init3(
        &self,
        peer_key: &[u8],
        x: &[u8; 64],
        n: &[u8; 64],
        level: u32,
        ts: u64,
    ) -> [u8; 32] {
        let mut mac = HmacSha256::new_from_slice(&self.hmac_secret).unwrap();
        mac.update(b"init3");
        mac.update(peer_key);
        mac.update(x);
        mac.update(n);
        mac.update(&level.to_be_bytes());
        mac.update(&ts.to_be_bytes());
        mac.finalize().into_bytes().into()
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn copy_be_padded(v: &BigUint, out: &mut [u8; 64]) {
    let bytes = v.to_bytes_be();
    let take = bytes.len().min(64);
    out[64 - take..].copy_from_slice(&bytes[bytes.len() - take..]);
}

fn generate_256bit_prime() -> BigUint {
    let mut rng = rand::thread_rng();
    let mut buf = [0u8; 32];
    loop {
        rng.fill_bytes(&mut buf);
        // Set MSB (256-bit) and LSB (odd).
        buf[0] |= 0x80;
        buf[31] |= 0x01;
        let candidate = BigUint::from_bytes_be(&buf);
        if is_probable_prime(&candidate) {
            return candidate;
        }
    }
}

fn is_probable_prime(n: &BigUint) -> bool {
    const SMALL_PRIMES: &[u32] = &[
        3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89,
        97,
    ];
    for &p in SMALL_PRIMES {
        if n == &BigUint::from(p) {
            return true;
        }
        if n % p == BigUint::from(0u32) {
            return false;
        }
    }

    let one = BigUint::from(1u32);
    let n_minus_1 = n - &one;
    let mut d = n_minus_1.clone();
    let mut s = 0u32;
    while (&d % 2u32) == BigUint::from(0u32) {
        d >>= 1usize;
        s += 1;
    }

    // 20 Miller-Rabin rounds using fixed + random bases.
    let mut rng = rand::thread_rng();
    let mut a_buf = [0u8; 32];
    for round in 0..20 {
        let a = if round < 8 {
            BigUint::from(SMALL_PRIMES[round])
        } else {
            rng.fill_bytes(&mut a_buf);
            a_buf[0] &= 0x3f;
            let cand = BigUint::from_bytes_be(&a_buf);
            if cand <= BigUint::from(2u32) || cand >= n_minus_1 {
                continue;
            }
            cand
        };

        let mut x = a.modpow(&d, n);
        if x == one || x == n_minus_1 {
            continue;
        }
        let mut composite = true;
        for _ in 1..s {
            x = (&x * &x) % n;
            if x == n_minus_1 {
                composite = false;
                break;
            }
        }
        if composite {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn solve_client(x: &[u8; 64], n: &[u8; 64], level: u32) -> [u8; 64] {
        let xi = BigUint::from_bytes_be(x);
        let ni = BigUint::from_bytes_be(n);
        let e = BigUint::from(1u8) << level as usize;
        let yi = xi.modpow(&e, &ni);
        let mut y = [0u8; 64];
        copy_be_padded(&yi, &mut y);
        y
    }

    #[test]
    fn full_init_puzzle_roundtrip() {
        let engine = RsaPuzzleEngine::new(200);
        let peer = b"127.0.0.1:40001";
        let random0 = [0x11, 0x22, 0x33, 0x44];
        let now = 1_750_000_000u64;

        let (r1, r0_rev) = engine.issue_init1(peer, &random0, now);
        assert_eq!(r0_rev, [0x44, 0x33, 0x22, 0x11]);

        let (x, n, level, r2) = engine
            .verify_init2_and_issue_init3(peer, &r1, &r0_rev, now + 1)
            .expect("valid init2");
        let y = solve_client(&x, &n, level);
        engine
            .verify_init4(peer, &x, &n, level, &r2, &y, now + 2)
            .expect("valid init4");
    }

    #[test]
    fn rejects_tampered_y_wrong_peer_and_expired_cookie() {
        let engine = RsaPuzzleEngine::new(100);
        let peer = b"127.0.0.1:40001";
        let now = 1_750_000_000u64;
        let (r1, r0_rev) = engine.issue_init1(peer, &[1, 2, 3, 4], now);
        let (x, n, level, r2) = engine
            .verify_init2_and_issue_init3(peer, &r1, &r0_rev, now)
            .unwrap();
        let y = solve_client(&x, &n, level);

        // Wrong peer rejected.
        assert!(engine
            .verify_init4(b"127.0.0.1:40002", &x, &n, level, &r2, &y, now)
            .is_err());

        // Expired cookie rejected.
        assert!(engine
            .verify_init4(peer, &x, &n, level, &r2, &y, now + 200)
            .is_err());

        // Wrong y rejected.
        let mut bad_y = y;
        bad_y[63] ^= 0x01;
        assert!(engine
            .verify_init4(peer, &x, &n, level, &r2, &bad_y, now)
            .is_err());
    }
}
