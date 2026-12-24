// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use super::*;

#[test]
fn both_sides_derive_the_same_keys() {
    let device = generate_key();
    let platform = generate_key();
    let (dx, dy) = public_coords(&device);
    let (px, py) = public_coords(&platform);
    let ours = derive(&platform, &dx, &dy).unwrap();
    let theirs = derive(&device, &px, &py).unwrap();
    assert_eq!(*ours.aes, *theirs.aes);
    assert_eq!(*ours.hmac, *theirs.hmac);
    assert_ne!(*ours.aes, *ours.hmac);
}

#[test]
fn aes_round_trip_and_iv_prefix() {
    let key = [7u8; 32];
    let ct = aes_encrypt(&key, &[1u8; 32]);
    assert_eq!(ct.len(), 48);
    let pt = aes_decrypt(&key, &ct).unwrap();
    assert_eq!(&pt[..], &[1u8; 32]);
    assert!(aes_decrypt(&key, &ct[..31]).is_none());
}

#[test]
fn pin_hash_is_left_16_of_sha256_under_the_session_key() {
    let device = generate_key();
    let platform = generate_key();
    let (dx, dy) = public_coords(&device);
    let agreement = derive(&platform, &dx, &dy).unwrap();
    let enc = pin_hash_enc(&agreement, "1234");
    assert_eq!(enc.len(), 32);
    let plain = aes_decrypt(&agreement.aes, &enc).unwrap();
    assert_eq!(&plain[..], &Sha256::digest(b"1234")[..16]);
}

#[test]
fn hmac_matches_rfc4231_case_1() {
    let key = [0x0bu8; 20];
    let mac = hmac256(&key, b"Hi There");
    assert_eq!(
        cbor::hex(&mac),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
}

#[test]
fn cose_key_has_the_ctap_shape() {
    let k = cose_key(&[1u8; 32], &[2u8; 32]);
    assert_eq!(cbor::as_i64(cbor::get(&k, 3).unwrap()), Some(-25));
    assert_eq!(cbor::get(&k, -2).and_then(cbor::as_bytes).unwrap().len(), 32);
}

#[test]
fn pin_text_bounds() {
    assert!(validate_pin_text("123").is_err());
    assert!(validate_pin_text("1234").is_ok());
    assert!(validate_pin_text(&"x".repeat(64)).is_err());
}
