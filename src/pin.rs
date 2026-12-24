// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use aes::Aes256;
use ciborium::value::Value;
use cipher::block_padding::NoPadding;
use cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use p256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use p256::elliptic_curve::{Generate, common::getrandom::SysRng, rand_core::UnwrapErr};
use p256::{PublicKey, Sec1Point, SecretKey};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::cbor::{self, iv};
use crate::hid::{Control, Ctap, CtapErr};

pub const CTAP_CLIENT_PIN: u8 = 0x06;
pub const PERM_CRED_MGMT: i64 = 0x04;
pub const PERM_ACFG: i64 = 0x20;
const PROTOCOL: i64 = 2;
const SUB_GET_RETRIES: i64 = 1;
const SUB_GET_KEY_AGREEMENT: i64 = 2;
const SUB_SET_PIN: i64 = 3;
const SUB_CHANGE_PIN: i64 = 4;
const SUB_GET_TOKEN_WITH_PERMISSIONS: i64 = 9;
pub const MAX_PIN_BYTES: usize = 63;
pub const MIN_PIN_CODEPOINTS: usize = 4;

pub type Token = Zeroizing<[u8; 32]>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retries {
    pub left: u8,
    pub needs_replug: bool,
}

pub fn hmac256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac accepts any key length");
    m.update(msg);
    m.finalize().into_bytes().into()
}

fn hkdf32(info: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut okm = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(&[0u8; 32]), ikm)
        .expand(info, okm.as_mut())
        .expect("32 bytes is a valid HKDF length");
    okm
}

pub fn generate_key() -> SecretKey {
    let mut rng = UnwrapErr(SysRng);
    loop {
        let key = SecretKey::generate_from_rng(&mut rng);
        if !bool::from(key.as_scalar_value().is_zero()) {
            return key;
        }
    }
}

pub fn public_coords(sk: &SecretKey) -> ([u8; 32], [u8; 32]) {
    let ep = sk.public_key().to_sec1_point(false);
    let (mut x, mut y) = ([0u8; 32], [0u8; 32]);
    x.copy_from_slice(ep.x().expect("uncompressed point has x"));
    y.copy_from_slice(ep.y().expect("uncompressed point has y"));
    (x, y)
}

pub fn ecdh_x(sk: &SecretKey, px: &[u8; 32], py: &[u8; 32]) -> Option<Zeroizing<[u8; 32]>> {
    let ep = Sec1Point::from_affine_coordinates(px.into(), py.into(), false);
    let peer = Option::<PublicKey>::from(PublicKey::from_sec1_point(&ep))?;
    let shared = p256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), peer.as_affine());
    let mut z = Zeroizing::new([0u8; 32]);
    z.copy_from_slice(shared.raw_secret_bytes());
    Some(z)
}

pub fn cose_key(x: &[u8], y: &[u8]) -> Value {
    Value::Map(vec![
        (iv(1), iv(2)),
        (iv(3), iv(-25)),
        (iv(-1), iv(1)),
        (iv(-2), cbor::bytes(x)),
        (iv(-3), cbor::bytes(y)),
    ])
}

fn coord(cose: &Value, key: i64) -> Result<[u8; 32], CtapErr> {
    match cbor::get(cose, key).and_then(cbor::as_bytes) {
        Some(b) if b.len() <= 32 => {
            let mut out = [0u8; 32];
            out[32 - b.len()..].copy_from_slice(b);
            Ok(out)
        }
        _ => Err(CtapErr::Protocol("missing key-agreement coordinate".into())),
    }
}

pub fn aes_encrypt(key: &[u8; 32], pt: &[u8]) -> Vec<u8> {
    let mut iv = [0u8; 16];
    OsRng.fill_bytes(&mut iv);
    let mut buf = pt.to_vec();
    let n = buf.len();
    cbc::Encryptor::<Aes256>::new_from_slices(key, &iv)
        .expect("key and iv lengths are fixed")
        .encrypt_padded_mut::<NoPadding>(&mut buf, n)
        .expect("plaintext is block aligned");
    let mut out = iv.to_vec();
    out.extend_from_slice(&buf);
    out
}

pub fn aes_decrypt(key: &[u8; 32], data: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if data.len() < 32 || data.len() % 16 != 0 {
        return None;
    }
    let (iv, ct) = data.split_at(16);
    let mut buf = Zeroizing::new(ct.to_vec());
    cbc::Decryptor::<Aes256>::new_from_slices(key, iv)
        .ok()?
        .decrypt_padded_mut::<NoPadding>(&mut buf)
        .ok()?;
    Some(buf)
}

pub struct Agreement {
    pub aes: Zeroizing<[u8; 32]>,
    pub hmac: Zeroizing<[u8; 32]>,
    pub platform_key: Value,
}

pub fn derive(sk: &SecretKey, dev_x: &[u8; 32], dev_y: &[u8; 32]) -> Result<Agreement, CtapErr> {
    let z = ecdh_x(sk, dev_x, dev_y)
        .ok_or_else(|| CtapErr::Protocol("key agreement failed".into()))?;
    let (x, y) = public_coords(sk);
    Ok(Agreement {
        aes: hkdf32(b"CTAP2 AES key", z.as_ref()),
        hmac: hkdf32(b"CTAP2 HMAC key", z.as_ref()),
        platform_key: cose_key(&x, &y),
    })
}

pub fn client_pin(
    ctap: &mut Ctap,
    ctl: &mut Control<'_>,
    fields: Value,
) -> Result<Value, CtapErr> {
    ctap.call(CTAP_CLIENT_PIN, Some(&fields), ctl)?
        .ok_or_else(|| CtapErr::Protocol("empty clientPIN reply".into()))
}

fn client_pin_ack(ctap: &mut Ctap, ctl: &mut Control<'_>, fields: Value) -> Result<(), CtapErr> {
    ctap.call(CTAP_CLIENT_PIN, Some(&fields), ctl).map(|_| ())
}

pub fn retries(ctap: &mut Ctap, ctl: &mut Control<'_>) -> Result<Retries, CtapErr> {
    let v = client_pin(
        ctap,
        ctl,
        Value::Map(vec![(iv(1), iv(PROTOCOL)), (iv(2), iv(SUB_GET_RETRIES))]),
    )?;
    let left = cbor::get(&v, 3)
        .and_then(cbor::as_u64)
        .ok_or_else(|| CtapErr::Protocol("no retry counter in reply".into()))?;
    let needs_replug = matches!(cbor::get(&v, 4), Some(Value::Bool(true)));
    Ok(Retries {
        left: left.min(255) as u8,
        needs_replug,
    })
}

pub fn key_agreement(ctap: &mut Ctap, ctl: &mut Control<'_>) -> Result<Agreement, CtapErr> {
    let ka = client_pin(
        ctap,
        ctl,
        Value::Map(vec![
            (iv(1), iv(PROTOCOL)),
            (iv(2), iv(SUB_GET_KEY_AGREEMENT)),
        ]),
    )?;
    let auth = cbor::get(&ka, 1)
        .ok_or_else(|| CtapErr::Protocol("no key agreement in reply".into()))?;
    let (ax, ay) = (coord(auth, -2)?, coord(auth, -3)?);
    let sk = generate_key();
    derive(&sk, &ax, &ay)
}

pub fn pin_hash_enc(agreement: &Agreement, pin: &str) -> Vec<u8> {
    let mut h = Sha256::digest(pin.as_bytes());
    let enc = aes_encrypt(&agreement.aes, &h[..16]);
    h.as_mut_slice().zeroize();
    enc
}

pub fn get_token(
    ctap: &mut Ctap,
    ctl: &mut Control<'_>,
    pin: &str,
    perms: i64,
) -> Result<Token, CtapErr> {
    get_token_for(ctap, ctl, pin, perms, None)
}

pub fn get_token_for(
    ctap: &mut Ctap,
    ctl: &mut Control<'_>,
    pin: &str,
    perms: i64,
    rp_id: Option<&str>,
) -> Result<Token, CtapErr> {
    let agreement = key_agreement(ctap, ctl)?;
    let mut req = vec![
        (iv(1), iv(PROTOCOL)),
        (iv(2), iv(SUB_GET_TOKEN_WITH_PERMISSIONS)),
        (iv(3), agreement.platform_key.clone()),
        (iv(6), cbor::bytes(&pin_hash_enc(&agreement, pin))),
        (iv(9), iv(perms)),
    ];
    if let Some(rp) = rp_id {
        req.push((iv(10), cbor::text(rp)));
    }
    let resp = client_pin(ctap, ctl, Value::Map(req))?;
    let enc = cbor::get(&resp, 2)
        .and_then(cbor::as_bytes)
        .ok_or_else(|| CtapErr::Protocol("no token in reply".into()))?;
    let plain = aes_decrypt(&agreement.aes, enc)
        .ok_or_else(|| CtapErr::Protocol("token could not be decrypted".into()))?;
    if plain.len() != 32 {
        return Err(CtapErr::Protocol("unexpected token length".into()));
    }
    let mut tok = Zeroizing::new([0u8; 32]);
    tok.copy_from_slice(&plain);
    Ok(tok)
}

fn new_pin_enc(agreement: &Agreement, new_pin: &str) -> Zeroizing<Vec<u8>> {
    let mut padded = Zeroizing::new(new_pin.as_bytes().to_vec());
    padded.resize(64, 0);
    Zeroizing::new(aes_encrypt(&agreement.aes, &padded))
}

pub fn set_pin(ctap: &mut Ctap, ctl: &mut Control<'_>, new_pin: &str) -> Result<(), CtapErr> {
    validate_pin_text(new_pin).map_err(CtapErr::Protocol)?;
    let agreement = key_agreement(ctap, ctl)?;
    let enc = new_pin_enc(&agreement, new_pin);
    let auth = hmac256(agreement.hmac.as_ref(), &enc);
    client_pin_ack(
        ctap,
        ctl,
        Value::Map(vec![
            (iv(1), iv(PROTOCOL)),
            (iv(2), iv(SUB_SET_PIN)),
            (iv(3), agreement.platform_key.clone()),
            (iv(4), cbor::bytes(&auth)),
            (iv(5), cbor::bytes(&enc)),
        ]),
    )
}

pub fn change_pin(
    ctap: &mut Ctap,
    ctl: &mut Control<'_>,
    current: &str,
    new_pin: &str,
) -> Result<(), CtapErr> {
    validate_pin_text(new_pin).map_err(CtapErr::Protocol)?;
    let agreement = key_agreement(ctap, ctl)?;
    let enc = new_pin_enc(&agreement, new_pin);
    let old = pin_hash_enc(&agreement, current);
    let mut msg = Zeroizing::new(enc.to_vec());
    msg.extend_from_slice(&old);
    let auth = hmac256(agreement.hmac.as_ref(), &msg);
    client_pin_ack(
        ctap,
        ctl,
        Value::Map(vec![
            (iv(1), iv(PROTOCOL)),
            (iv(2), iv(SUB_CHANGE_PIN)),
            (iv(3), agreement.platform_key.clone()),
            (iv(4), cbor::bytes(&auth)),
            (iv(5), cbor::bytes(&enc)),
            (iv(6), cbor::bytes(&old)),
        ]),
    )
}

pub fn validate_pin_text(pin: &str) -> Result<(), String> {
    if pin.chars().count() < MIN_PIN_CODEPOINTS {
        return Err("A FIDO PIN is at least 4 characters.".into());
    }
    if pin.len() > MAX_PIN_BYTES {
        return Err("A FIDO PIN is at most 63 bytes.".into());
    }
    Ok(())
}

#[cfg(test)]
#[path = "pin_tests.rs"]
mod tests;
