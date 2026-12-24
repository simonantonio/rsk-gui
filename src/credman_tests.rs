// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::*;

fn token() -> Token {
    Zeroizing::new([0x42u8; 32])
}

fn text_map(pairs: Vec<(&str, Value)>) -> Value {
    Value::Map(pairs.into_iter().map(|(k, v)| (cbor::text(k), v)).collect())
}

#[test]
fn delete_params_encode_to_the_ctap_shape() {
    let enc = cbor::encode(&delete_params(&[1, 2]));
    assert_eq!(
        cbor::hex(&enc),
        "a102a262696442010264747970656a7075626c69632d6b6579"
    );
}

#[test]
fn auth_param_covers_subcommand_then_encoded_params() {
    let params = delete_params(&[1, 2]);
    let got = auth_param(&token(), 6, Some(&params));
    let mut msg = vec![6u8];
    msg.extend_from_slice(&cbor::encode(&params));
    let mut m = Hmac::<Sha256>::new_from_slice(&[0x42u8; 32]).unwrap();
    m.update(&msg);
    assert_eq!(got, m.finalize().into_bytes().to_vec());
    let meta = auth_param(&token(), 1, None);
    let mut m = Hmac::<Sha256>::new_from_slice(&[0x42u8; 32]).unwrap();
    m.update(&[1]);
    assert_eq!(meta, m.finalize().into_bytes().to_vec());
}

#[test]
fn request_carries_protocol_two_and_param() {
    let r = request(2, None, Some(&token()));
    assert_eq!(cbor::as_i64(cbor::get(&r, 1).unwrap()), Some(2));
    assert_eq!(cbor::as_i64(cbor::get(&r, 3).unwrap()), Some(2));
    assert_eq!(cbor::get(&r, 4).and_then(cbor::as_bytes).unwrap().len(), 32);
    let next = request(3, None, None);
    assert!(cbor::get(&next, 3).is_none());
    assert!(cbor::get(&next, 4).is_none());
}

#[test]
fn metadata_parses_counts() {
    let v = Value::Map(vec![(iv(1), iv(5)), (iv(2), iv(20))]);
    let c = parse_capacity(&v).unwrap();
    assert_eq!(c, Capacity { stored: 5, remaining: 20 });
    assert_eq!(c.total(), 25);
    assert!(parse_capacity(&Value::Map(vec![])).is_none());
}

#[test]
fn rp_and_credential_entries_parse() {
    let rp_reply = Value::Map(vec![
        (
            iv(3),
            text_map(vec![
                ("id", cbor::text("example.com")),
                ("name", cbor::text("Example")),
            ]),
        ),
        (iv(4), cbor::bytes(&[9u8; 32])),
        (iv(5), iv(2)),
    ]);
    let rp = parse_rp(&rp_reply).unwrap();
    assert_eq!(rp.id, "example.com");
    assert_eq!(rp.name.as_deref(), Some("Example"));
    assert_eq!(rp.id_hash, vec![9u8; 32]);

    let cred_reply = Value::Map(vec![
        (
            iv(6),
            text_map(vec![
                ("id", cbor::bytes(&[7, 7])),
                ("name", cbor::text("alice")),
                ("displayName", cbor::text("Alice A")),
            ]),
        ),
        (
            iv(7),
            text_map(vec![
                ("id", cbor::bytes(&[1, 2, 3, 4])),
                ("type", cbor::text("public-key")),
            ]),
        ),
        (iv(8), Value::Map(vec![(iv(1), iv(2)), (iv(3), iv(-7))])),
        (iv(9), iv(3)),
        (iv(10), iv(2)),
    ]);
    let p = parse_credential(&cred_reply, &rp).unwrap();
    assert_eq!(p.rp_id, "example.com");
    assert_eq!(p.user_name.as_deref(), Some("alice"));
    assert_eq!(p.display_name.as_deref(), Some("Alice A"));
    assert_eq!(p.credential_id, vec![1, 2, 3, 4]);
    assert_eq!(p.user_id, vec![7, 7]);
    assert_eq!(p.algorithm_text(), Some("ES256"));
    assert_eq!(p.cred_protect_text(), Some("verification optional with credential ID list"));
    assert_eq!(p.label(), "alice");
}

#[test]
fn credential_without_user_name_falls_back() {
    let rp = RpEntry {
        id: "a.test".into(),
        name: None,
        id_hash: vec![0; 32],
    };
    let cred_reply = Value::Map(vec![
        (iv(6), text_map(vec![("id", cbor::bytes(&[1]))])),
        (iv(7), text_map(vec![("id", cbor::bytes(&[2]))])),
    ]);
    let p = parse_credential(&cred_reply, &rp).unwrap();
    assert_eq!(p.label(), "(no user name)");
    assert!(parse_credential(&Value::Map(vec![]), &rp).is_none());
}
