//! SNMPv3 User-based Security Model (RFC 3414, RFC 3826, RFC 7860).
//!
//! Implemented: password-to-key and key localization, HMAC-MD5-96,
//! HMAC-SHA-96, HMAC-SHA-256-192 (usmHMAC192SHA256AuthProtocol), CBC-DES and
//! CFB128-AES-128 privacy. Not implemented: 3DES, AES-192/256 and the key
//! extension algorithms they need. The client trusts the time it learned
//! from the agent's own reports; the time window is enforced by the
//! notification receiver ([`crate::notify`]) for informs, where ONO is
//! authoritative, plus a replay high-water mark for traps.

use std::ops::Range;

use aes::Aes128;
use cbc::cipher::{Block, BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use des::Des;
use hmac::{Hmac, KeyInit, Mac};
use md5::{Digest, Md5};
use sha1::Sha1;
use sha2::Sha256;

use crate::ber::DecodeError;
use crate::error::{Error, Result};
use crate::pdu::{self, MsgData, ScopedPdu, UsmParams, flags};

/// Authentication protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthProtocol {
    /// usmHMACMD5AuthProtocol (HMAC-MD5-96)
    Md5,
    /// usmHMACSHAAuthProtocol (HMAC-SHA-96)
    Sha1,
    /// usmHMAC192SHA256AuthProtocol (RFC 7860)
    Sha256,
}

impl AuthProtocol {
    /// Length of msgAuthenticationParameters on the wire.
    pub fn mac_len(self) -> usize {
        match self {
            Self::Md5 | Self::Sha1 => 12,
            Self::Sha256 => 24,
        }
    }
}

/// Privacy protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PrivProtocol {
    /// usmDESPrivProtocol (CBC-DES)
    Des,
    /// usmAesCfb128Protocol (RFC 3826)
    Aes128,
}

/// Minimum password length required by RFC 3414 section 11.2.
pub const MIN_PASSWORD_LEN: usize = 8;

fn hash(proto: AuthProtocol, parts: &[&[u8]]) -> Vec<u8> {
    fn run<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
        let mut d = D::new();
        for p in parts {
            d.update(p);
        }
        d.finalize().to_vec()
    }
    match proto {
        AuthProtocol::Md5 => run::<Md5>(parts),
        AuthProtocol::Sha1 => run::<Sha1>(parts),
        AuthProtocol::Sha256 => run::<Sha256>(parts),
    }
}

/// RFC 3414 A.2 password-to-key: hash 1 MiB of the repeated password.
pub fn password_to_key(proto: AuthProtocol, password: &[u8]) -> Result<Vec<u8>> {
    fn run<D: Digest>(pw: &[u8]) -> Vec<u8> {
        let mut d = D::new();
        let mut block = [0u8; 64];
        let mut idx = 0usize;
        for _ in 0..(1_048_576 / 64) {
            for b in block.iter_mut() {
                *b = pw.get(idx % pw.len()).copied().unwrap_or(0);
                idx += 1;
            }
            d.update(block);
        }
        d.finalize().to_vec()
    }
    if password.len() < MIN_PASSWORD_LEN {
        return Err(Error::Config(
            "SNMPv3 passwords must be at least 8 characters",
        ));
    }
    Ok(match proto {
        AuthProtocol::Md5 => run::<Md5>(password),
        AuthProtocol::Sha1 => run::<Sha1>(password),
        AuthProtocol::Sha256 => run::<Sha256>(password),
    })
}

/// RFC 3414 A.2 key localization: `H(Ku || engineID || Ku)`.
pub fn localize_key(proto: AuthProtocol, ku: &[u8], engine_id: &[u8]) -> Vec<u8> {
    hash(proto, &[ku, engine_id, ku])
}

/// Truncated HMAC over `data`.
pub(crate) fn mac(proto: AuthProtocol, key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    const BAD: Error = Error::Crypto("HMAC key rejected");
    let full = match proto {
        AuthProtocol::Md5 => {
            let mut m = <Hmac<Md5> as KeyInit>::new_from_slice(key).map_err(|_| BAD)?;
            m.update(data);
            m.finalize().into_bytes().to_vec()
        }
        AuthProtocol::Sha1 => {
            let mut m = <Hmac<Sha1> as KeyInit>::new_from_slice(key).map_err(|_| BAD)?;
            m.update(data);
            m.finalize().into_bytes().to_vec()
        }
        AuthProtocol::Sha256 => {
            let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).map_err(|_| BAD)?;
            m.update(data);
            m.finalize().into_bytes().to_vec()
        }
    };
    full.get(..proto.mac_len())
        .map(<[u8]>::to_vec)
        .ok_or(Error::Crypto("HMAC output too short"))
}

/// Fill the (zeroed) authentication parameters of `msg` in place.
pub(crate) fn sign(proto: AuthProtocol, key: &[u8], msg: &mut [u8], r: Range<usize>) -> Result<()> {
    let m = mac(proto, key, msg)?;
    let slot = msg
        .get_mut(r)
        .ok_or(Error::Crypto("auth params out of range"))?;
    if slot.len() != m.len() {
        return Err(Error::Crypto("auth params length mismatch"));
    }
    slot.copy_from_slice(&m);
    Ok(())
}

/// Verify the authentication parameters of a received message.
pub(crate) fn verify(proto: AuthProtocol, key: &[u8], msg: &[u8], r: Range<usize>) -> bool {
    let Some(received) = msg.get(r.clone()) else {
        return false;
    };
    if received.len() != proto.mac_len() {
        return false;
    }
    let mut zeroed = msg.to_vec();
    if let Some(slot) = zeroed.get_mut(r) {
        slot.fill(0);
    }
    let Ok(expected) = mac(proto, key, &zeroed) else {
        return false;
    };
    // Constant-time comparison.
    expected
        .iter()
        .zip(received)
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

/// Encrypt a ScopedPDU; returns (ciphertext, msgPrivacyParameters).
pub(crate) fn encrypt(
    proto: PrivProtocol,
    key: &[u8],
    boots: u32,
    time: u32,
    salt: u64,
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    match proto {
        PrivProtocol::Des => {
            let (k, pre_iv) = des_key(key)?;
            // RFC 3414 8.1.1.1: salt = engineBoots || local 32-bit integer.
            let mut salt_bytes = [0u8; 8];
            salt_bytes[..4].copy_from_slice(&boots.to_be_bytes());
            salt_bytes[4..].copy_from_slice(&(salt as u32).to_be_bytes());
            let iv: Vec<u8> = pre_iv.iter().zip(salt_bytes).map(|(a, b)| a ^ b).collect();
            let mut enc = cbc::Encryptor::<Des>::new_from_slices(k, &iv)
                .map_err(|_| Error::Crypto("DES key/IV length"))?;
            let mut out = Vec::with_capacity(plaintext.len() + 8);
            for chunk in plaintext.chunks(8) {
                let mut buf = [0u8; 8];
                buf[..chunk.len()].copy_from_slice(chunk);
                let mut block = Block::<cbc::Encryptor<Des>>::from(buf);
                enc.encrypt_block(&mut block);
                out.extend_from_slice(&block);
            }
            Ok((out, salt_bytes.to_vec()))
        }
        PrivProtocol::Aes128 => {
            let k = key.get(..16).ok_or(Error::Crypto("AES key too short"))?;
            let salt_bytes = salt.to_be_bytes();
            let iv = aes_iv(boots, time, &salt_bytes);
            let mut out = plaintext.to_vec();
            cfb_mode::Encryptor::<Aes128>::new_from_slices(k, &iv)
                .map_err(|_| Error::Crypto("AES key/IV length"))?
                .encrypt(&mut out);
            Ok((out, salt_bytes.to_vec()))
        }
    }
}

/// Decrypt an encryptedPDU. `boots`/`time` are the values carried in the
/// received message's security parameters.
pub(crate) fn decrypt(
    proto: PrivProtocol,
    key: &[u8],
    boots: u32,
    time: u32,
    priv_params: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    if priv_params.len() != 8 {
        return Err(Error::Crypto("msgPrivacyParameters must be 8 octets"));
    }
    match proto {
        PrivProtocol::Des => {
            if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(8) {
                return Err(Error::Crypto("DES ciphertext not a multiple of 8"));
            }
            let (k, pre_iv) = des_key(key)?;
            let iv: Vec<u8> = pre_iv.iter().zip(priv_params).map(|(a, b)| a ^ b).collect();
            let mut dec = cbc::Decryptor::<Des>::new_from_slices(k, &iv)
                .map_err(|_| Error::Crypto("DES key/IV length"))?;
            let mut out = Vec::with_capacity(ciphertext.len());
            for chunk in ciphertext.chunks(8) {
                let mut block = Block::<cbc::Decryptor<Des>>::try_from(chunk)
                    .map_err(|_| Error::Crypto("DES block"))?;
                dec.decrypt_block(&mut block);
                out.extend_from_slice(&block);
            }
            Ok(out)
        }
        PrivProtocol::Aes128 => {
            let k = key.get(..16).ok_or(Error::Crypto("AES key too short"))?;
            let iv = aes_iv(boots, time, priv_params);
            let mut out = ciphertext.to_vec();
            cfb_mode::Decryptor::<Aes128>::new_from_slices(k, &iv)
                .map_err(|_| Error::Crypto("AES key/IV length"))?
                .decrypt(&mut out);
            Ok(out)
        }
    }
}

fn des_key(key: &[u8]) -> Result<(&[u8], &[u8])> {
    match (key.get(..8), key.get(8..16)) {
        (Some(k), Some(iv)) => Ok((k, iv)),
        _ => Err(Error::Crypto("DES privacy key shorter than 16 octets")),
    }
}

fn aes_iv(boots: u32, time: u32, salt: &[u8]) -> Vec<u8> {
    let mut iv = Vec::with_capacity(16);
    iv.extend_from_slice(&boots.to_be_bytes());
    iv.extend_from_slice(&time.to_be_bytes());
    iv.extend_from_slice(salt);
    iv
}

/// Localized keys for one user at one engine.
#[derive(Clone)]
pub(crate) struct LocalKeys {
    pub auth: Option<(AuthProtocol, Vec<u8>)>,
    pub privacy: Option<(PrivProtocol, Vec<u8>)>,
}

impl LocalKeys {
    pub(crate) fn flags(&self) -> u8 {
        let mut f = 0;
        if self.auth.is_some() {
            f |= flags::AUTH;
        }
        if self.privacy.is_some() {
            f |= flags::PRIV;
        }
        f
    }
}

/// Build a complete, signed and (optionally) encrypted SNMPv3 message.
/// `usm.auth_params`/`priv_params` are filled in here.
pub(crate) fn seal(
    msg_id: i32,
    max_size: i32,
    extra_flags: u8,
    mut usm: UsmParams,
    keys: &LocalKeys,
    salt: u64,
    scoped: &ScopedPdu,
) -> Result<Vec<u8>> {
    let plain = pdu::encode_scoped_pdu(scoped);
    let msg_flags = keys.flags() | extra_flags;
    let cipher_text;
    let data = match &keys.privacy {
        Some((p, k)) if keys.auth.is_some() => {
            let (ct, params) = encrypt(*p, k, usm.boots, usm.time, salt, &plain)?;
            usm.priv_params = params;
            cipher_text = ct;
            MsgData::Encrypted(&cipher_text)
        }
        Some(_) => return Err(Error::Config("privacy requires authentication")),
        None => {
            usm.priv_params.clear();
            MsgData::Plain(&plain)
        }
    };
    usm.auth_params = match &keys.auth {
        Some((a, _)) => vec![0; a.mac_len()],
        None => Vec::new(),
    };
    let mut msg = pdu::encode_v3(msg_id, max_size, msg_flags, &usm, &data);
    if let Some((a, k)) = &keys.auth {
        let range = pdu::decode_v3(&msg)?.auth_range;
        sign(*a, k, &mut msg, range)?;
    }
    Ok(msg)
}

/// Result of [`open`].
#[derive(Debug, Clone)]
pub(crate) struct Opened {
    pub msg_id: i32,
    pub flags: u8,
    pub usm: UsmParams,
    pub scoped: ScopedPdu,
}

/// Why a received SNMPv3 message was rejected.
#[derive(Debug)]
#[allow(dead_code)] // payloads are kept for Debug output
pub(crate) enum OpenError {
    Decode(DecodeError),
    /// authFlag set but we hold no auth key (or privFlag and no priv key).
    MissingKey,
    BadDigest,
    Crypto(Error),
}

/// Verify and decrypt a received SNMPv3 message using `keys`.
pub(crate) fn open(buf: &[u8], keys: &LocalKeys) -> std::result::Result<Opened, OpenError> {
    let m = pdu::decode_v3(buf).map_err(OpenError::Decode)?;
    if m.flags & flags::AUTH != 0 {
        let Some((a, k)) = &keys.auth else {
            return Err(OpenError::MissingKey);
        };
        if !verify(*a, k, buf, m.auth_range.clone()) {
            return Err(OpenError::BadDigest);
        }
    }
    let scoped = match m.data {
        MsgData::Plain(b) => {
            if m.flags & flags::PRIV != 0 {
                return Err(OpenError::Decode(DecodeError::Malformed(
                    "privFlag set on plaintext scopedPDU",
                )));
            }
            pdu::decode_scoped_pdu(b).map_err(OpenError::Decode)?
        }
        MsgData::Encrypted(ct) => {
            if m.flags & flags::PRIV == 0 {
                return Err(OpenError::Decode(DecodeError::Malformed(
                    "encrypted scopedPDU without privFlag",
                )));
            }
            let Some((p, k)) = &keys.privacy else {
                return Err(OpenError::MissingKey);
            };
            let plain = decrypt(*p, k, m.usm.boots, m.usm.time, &m.usm.priv_params, ct)
                .map_err(OpenError::Crypto)?;
            pdu::decode_scoped_pdu(&plain).map_err(OpenError::Decode)?
        }
    };
    Ok(Opened {
        msg_id: m.msg_id,
        flags: m.flags,
        usm: m.usm,
        scoped,
    })
}
