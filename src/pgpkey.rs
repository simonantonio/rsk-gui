// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use sha1::Sha1;
use sha2::{Digest, Sha512};

pub const OID_ED25519: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01];
pub const OID_CV25519: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01];

const ALGO_ECDH: u8 = 18;
const ALGO_EDDSA: u8 = 22;
const HASH_SHA512: u8 = 10;
const KDF_SHA256_AES128: [u8; 4] = [0x03, 0x01, 0x08, 0x07];

const TAG_SIG: u8 = 2;
const TAG_PUBKEY: u8 = 6;
const TAG_UID: u8 = 13;
const TAG_SUBKEY: u8 = 14;

const SIG_POSITIVE_CERT: u8 = 0x13;
const SIG_SUBKEY_BINDING: u8 = 0x18;

const FLAGS_PRIMARY: u8 = 0x03;
const FLAGS_ENCRYPT: u8 = 0x0C;
const FLAGS_AUTH: u8 = 0x20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Sign,
    Encrypt,
    Auth,
}

#[derive(Debug, Clone)]
pub struct SlotKey {
    pub kind: Kind,
    pub created: u32,
    pub public: [u8; 32],
}

fn mpi(bytes: &[u8]) -> Vec<u8> {
    let skip = bytes.iter().take_while(|b| **b == 0).count();
    let b = &bytes[skip..];
    let bits = match b.first() {
        Some(first) => (b.len() - 1) * 8 + (8 - first.leading_zeros() as usize),
        None => 0,
    };
    let mut out = (bits as u16).to_be_bytes().to_vec();
    out.extend_from_slice(b);
    out
}

fn point_mpi(public: &[u8; 32]) -> Vec<u8> {
    let mut raw = Vec::with_capacity(33);
    raw.push(0x40);
    raw.extend_from_slice(public);
    mpi(&raw)
}

pub fn key_body(k: &SlotKey) -> Vec<u8> {
    let mut b = vec![0x04];
    b.extend_from_slice(&k.created.to_be_bytes());
    match k.kind {
        Kind::Sign | Kind::Auth => {
            b.push(ALGO_EDDSA);
            b.push(OID_ED25519.len() as u8);
            b.extend_from_slice(OID_ED25519);
            b.extend(point_mpi(&k.public));
        }
        Kind::Encrypt => {
            b.push(ALGO_ECDH);
            b.push(OID_CV25519.len() as u8);
            b.extend_from_slice(OID_CV25519);
            b.extend(point_mpi(&k.public));
            b.extend_from_slice(&KDF_SHA256_AES128);
        }
    }
    b
}

fn hashed_key(body: &[u8]) -> Vec<u8> {
    let mut v = vec![0x99];
    v.extend_from_slice(&(body.len() as u16).to_be_bytes());
    v.extend_from_slice(body);
    v
}

pub fn fingerprint(k: &SlotKey) -> [u8; 20] {
    let mut h = Sha1::new();
    h.update(hashed_key(&key_body(k)));
    h.finalize().into()
}

fn packet(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![0xC0 | tag];
    let n = body.len();
    if n < 192 {
        out.push(n as u8);
    } else if n < 8384 {
        let m = n - 192;
        out.push(((m >> 8) as u8) + 192);
        out.push((m & 0xFF) as u8);
    } else {
        out.push(0xFF);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

fn subpacket(kind: u8, data: &[u8]) -> Vec<u8> {
    let mut out = vec![(data.len() + 1) as u8, kind];
    out.extend_from_slice(data);
    out
}

fn common_hashed(now: u32, flags: u8, fpr: &[u8; 20]) -> Vec<u8> {
    let mut h = Vec::new();
    h.extend(subpacket(2, &now.to_be_bytes()));
    h.extend(subpacket(27, &[flags]));
    let mut issuer = vec![0x04];
    issuer.extend_from_slice(fpr);
    h.extend(subpacket(33, &issuer));
    h
}

fn uid_hashed(now: u32, fpr: &[u8; 20]) -> Vec<u8> {
    let mut h = common_hashed(now, FLAGS_PRIMARY, fpr);
    h.extend(subpacket(25, &[1]));
    h.extend(subpacket(11, &[9, 8, 7]));
    h.extend(subpacket(21, &[10, 9, 8]));
    h.extend(subpacket(22, &[2, 1, 0]));
    h.extend(subpacket(30, &[1]));
    h.extend(subpacket(23, &[0x80]));
    h
}

fn trailer(sig_type: u8, hashed: &[u8]) -> Vec<u8> {
    let mut t = vec![0x04, sig_type, ALGO_EDDSA, HASH_SHA512];
    t.extend_from_slice(&(hashed.len() as u16).to_be_bytes());
    t.extend_from_slice(hashed);
    let covered = t.len() as u32;
    t.extend_from_slice(&[0x04, 0xFF]);
    t.extend_from_slice(&covered.to_be_bytes());
    t
}

pub type Signer<'a> = dyn FnMut(&[u8; 64]) -> Result<[u8; 64], String> + 'a;

fn signature(
    signer: &mut Signer,
    sig_type: u8,
    prefix: &[u8],
    hashed: Vec<u8>,
    issuer_id: &[u8],
) -> Result<Vec<u8>, String> {
    let t = trailer(sig_type, &hashed);
    let mut h = Sha512::new();
    h.update(prefix);
    h.update(&t);
    let digest: [u8; 64] = h.finalize().into();
    let sig = signer(&digest)?;
    let mut body = t[..t.len() - 6].to_vec();
    let mut unhashed = subpacket(16, issuer_id);
    body.extend_from_slice(&(unhashed.len() as u16).to_be_bytes());
    body.append(&mut unhashed);
    body.extend_from_slice(&digest[..2]);
    body.extend(mpi(&sig[..32]));
    body.extend(mpi(&sig[32..]));
    Ok(packet(TAG_SIG, &body))
}

pub fn uid_string(name: &str, email: &str) -> Result<String, String> {
    let name = name.trim();
    let email = email.trim();
    if name.is_empty() {
        return Err("A name is required.".into());
    }
    if email.is_empty() {
        return Ok(name.to_string());
    }
    if !email.contains('@') || email.contains(['<', '>', ' ']) {
        return Err("That email address doesn't look right.".into());
    }
    Ok(format!("{name} <{email}>"))
}

pub fn build_public_key(
    keys: &[SlotKey; 3],
    uid: &str,
    now: u32,
    signer: &mut Signer,
) -> Result<Vec<u8>, String> {
    let primary = keys.iter().find(|k| k.kind == Kind::Sign).ok_or("no signing key")?;
    let enc = keys.iter().find(|k| k.kind == Kind::Encrypt).ok_or("no encryption key")?;
    let auth = keys.iter().find(|k| k.kind == Kind::Auth).ok_or("no authentication key")?;
    let fpr = fingerprint(primary);
    let key_id = &fpr[12..];
    let primary_body = key_body(primary);
    let primary_hashed = hashed_key(&primary_body);

    let mut out = packet(TAG_PUBKEY, &primary_body);
    out.extend(packet(TAG_UID, uid.as_bytes()));

    let mut prefix = primary_hashed.clone();
    prefix.push(0xB4);
    prefix.extend_from_slice(&(uid.len() as u32).to_be_bytes());
    prefix.extend_from_slice(uid.as_bytes());
    out.extend(signature(signer, SIG_POSITIVE_CERT, &prefix, uid_hashed(now, &fpr), key_id)?);

    for (sub, flags) in [(enc, FLAGS_ENCRYPT), (auth, FLAGS_AUTH)] {
        let body = key_body(sub);
        out.extend(packet(TAG_SUBKEY, &body));
        let mut prefix = primary_hashed.clone();
        prefix.extend(hashed_key(&body));
        out.extend(signature(
            signer,
            SIG_SUBKEY_BINDING,
            &prefix,
            common_hashed(now, flags, &fpr),
            key_id,
        )?);
    }
    Ok(out)
}

fn crc24(data: &[u8]) -> u32 {
    let mut crc: u32 = 0x00B7_04CE;
    for b in data {
        crc ^= u32::from(*b) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if crc & 0x0100_0000 != 0 {
                crc ^= 0x0186_4CFB;
            }
        }
    }
    crc & 0x00FF_FFFF
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |a, (i, b)| a | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

pub fn armor(data: &[u8]) -> String {
    let body = base64(data);
    let mut out = String::from("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n");
    for line in body.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap_or(""));
        out.push('\n');
    }
    let crc = crc24(data);
    out.push('=');
    out.push_str(&base64(&[(crc >> 16) as u8, (crc >> 8) as u8, crc as u8]));
    out.push_str("\n-----END PGP PUBLIC KEY BLOCK-----\n");
    out
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

#[cfg(test)]
#[path = "pgpkey_tests.rs"]
mod tests;
