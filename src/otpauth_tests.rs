// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use super::*;

#[test]
fn base32_matches_rfc4648_vectors() {
    assert_eq!(&decode_base32("MZXW6YTBOI======").unwrap()[..], b"foobar");
    assert_eq!(&decode_base32("MZXW6YQ").unwrap()[..], b"foob");
    assert_eq!(&decode_base32("mzxw 6ytb-oi").unwrap()[..], b"foobar");
    assert_eq!(
        &decode_base32("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap()[..],
        b"12345678901234567890"
    );
}

#[test]
fn base32_rejects_garbage() {
    assert!(decode_base32("").is_err());
    assert!(decode_base32("   ").is_err());
    assert!(decode_base32("AB1C").is_err());
    assert!(decode_base32("AB!C").is_err());
}

#[test]
fn percent_decoding() {
    assert_eq!(percent_decode("a%3Ab%20c"), "a:b c");
    assert_eq!(percent_decode("100%"), "100%");
    assert_eq!(percent_decode("x%4"), "x%4");
    assert_eq!(percent_decode("%zz"), "%zz");
    assert_eq!(percent_decode("m%C3%A9"), "mé");
}

#[test]
fn full_totp_uri() {
    let d = parse_uri(
        "otpauth://totp/GitHub:me%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub&algorithm=SHA256&digits=8&period=60",
    )
    .unwrap();
    assert_eq!(d.kind, Kind::Totp);
    assert_eq!(d.issuer, "GitHub");
    assert_eq!(d.name, "me@example.com");
    assert_eq!(d.algo, Algo::Sha256);
    assert_eq!(d.digits, 8);
    assert_eq!(d.period, 60);
    assert_eq!(&d.secret[..], b"12345678901234567890");
}

#[test]
fn issuer_parameter_wins_over_label_prefix() {
    let d = parse_uri("otpauth://totp/Old:bob?secret=MZXW6YTBOI&issuer=New").unwrap();
    assert_eq!(d.issuer, "New");
    assert_eq!(d.name, "bob");
}

#[test]
fn label_without_issuer_and_defaults() {
    let d = parse_uri("otpauth://hotp/bob?secret=MZXW6YTBOI&counter=7").unwrap();
    assert_eq!(d.kind, Kind::Hotp);
    assert_eq!(d.issuer, "");
    assert_eq!(d.name, "bob");
    assert_eq!(d.counter, 7);
    assert_eq!(d.digits, 6);
    assert_eq!(d.period, 30);
    assert_eq!(d.algo, Algo::Sha1);
}

#[test]
fn bad_uris_are_explained() {
    assert!(parse_uri("https://example.com").is_err());
    assert!(parse_uri("otpauth://totp/x").unwrap_err().contains("secret"));
    assert!(parse_uri("otpauth://steam/x?secret=MZXW6YTBOI").is_err());
    assert!(parse_uri("otpauth://totp/x?secret=MZXW6YTBOI&digits=9").is_err());
    assert!(parse_uri("otpauth://totp/x?secret=MZXW6YTBOI&algorithm=MD5").is_err());
    assert!(parse_uri("otpauth://totp/x?secret=MZXW6YTBOI&period=0").is_err());
}

#[test]
fn debug_never_prints_the_secret() {
    let d = parse_uri("otpauth://totp/x?secret=MZXW6YTBOI").unwrap();
    let text = format!("{d:?}");
    assert!(!text.contains("MZXW"));
    assert!(text.contains("hidden"));
}
