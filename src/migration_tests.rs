// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use super::*;

fn varint(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return out;
        }
        out.push(b | 0x80);
    }
}

fn len_field(num: u64, data: &[u8]) -> Vec<u8> {
    let mut out = varint((num << 3) | 2);
    out.extend(varint(data.len() as u64));
    out.extend_from_slice(data);
    out
}

fn varint_field(num: u64, v: u64) -> Vec<u8> {
    let mut out = varint(num << 3);
    out.extend(varint(v));
    out
}

fn entry(secret: &[u8], name: &str, issuer: &str, algo: u64, digits: u64, kind: u64) -> Vec<u8> {
    let mut e = len_field(1, secret);
    e.extend(len_field(2, name.as_bytes()));
    e.extend(len_field(3, issuer.as_bytes()));
    e.extend(varint_field(4, algo));
    e.extend(varint_field(5, digits));
    e.extend(varint_field(6, kind));
    e
}

fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |a, (i, b)| a | (u32::from(*b) << (16 - 8 * i)));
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

fn link(payload: &[u8]) -> String {
    let enc = b64(payload).replace('+', "%2B").replace('/', "%2F").replace('=', "%3D");
    format!("otpauth-migration://offline?data={enc}")
}

#[test]
fn base64_matches_known_vectors() {
    assert_eq!(&base64_decode("Zm9vYmFy").unwrap()[..], b"foobar");
    assert_eq!(&base64_decode("Zm9vYg==").unwrap()[..], b"foob");
    assert_eq!(&base64_decode("Zm9vYg").unwrap()[..], b"foob");
    assert!(base64_decode("Zm9v!mFy").is_err());
}

#[test]
fn parses_two_accounts_from_one_link() {
    let mut payload = len_field(1, &entry(b"12345678901234567890", "alice@example.com", "Example", 1, 1, 2));
    payload.extend(len_field(1, &entry(b"abcdefghij", "GitHub:bob", "", 2, 2, 1)));
    payload.extend(varint_field(2, 1));
    let items = parse_links(&link(&payload)).unwrap();
    assert_eq!(items.len(), 2);
    let a = &items[0];
    assert!(a.skip.is_none());
    assert_eq!(a.draft.issuer, "Example");
    assert_eq!(a.draft.name, "alice@example.com");
    assert_eq!(&a.draft.secret[..], b"12345678901234567890");
    assert_eq!(a.draft.digits, 6);
    assert!(matches!(a.draft.kind, Kind::Totp));
    let b = &items[1];
    assert_eq!(b.draft.issuer, "GitHub");
    assert_eq!(b.draft.name, "bob");
    assert_eq!(b.draft.digits, 8);
    assert!(matches!(b.draft.kind, Kind::Hotp));
    assert!(matches!(b.draft.algo, Algo::Sha256));
}

#[test]
fn strips_a_repeated_issuer_prefix_from_the_name() {
    let payload = len_field(1, &entry(b"secret1234", "Example:alice", "Example", 1, 1, 2));
    let items = parse_links(&link(&payload)).unwrap();
    assert_eq!(items[0].draft.name, "alice");
    assert_eq!(items[0].draft.issuer, "Example");
}

#[test]
fn md5_and_unknown_digit_codes_are_skipped_with_a_reason() {
    let mut payload = len_field(1, &entry(b"secret1234", "a", "A", 4, 1, 2));
    payload.extend(len_field(1, &entry(b"secret1234", "b", "B", 1, 9, 2)));
    let items = parse_links(&link(&payload)).unwrap();
    assert!(items[0].skip.as_deref().unwrap().contains("MD5"));
    assert!(items[1].skip.is_some());
}

#[test]
fn several_links_are_merged_and_noise_is_ignored() {
    let one = link(&len_field(1, &entry(b"secret1234", "a", "A", 1, 1, 2)));
    let two = link(&len_field(1, &entry(b"secret5678", "b", "B", 1, 1, 2)));
    let items = parse_links(&format!("first:\n{one}\n\nsecond: {two}\n")).unwrap();
    assert_eq!(items.len(), 2);
}

#[test]
fn rejects_text_without_a_migration_link_and_truncated_data() {
    assert!(parse_links("otpauth://totp/x?secret=ABC").is_err());
    let good = link(&len_field(1, &entry(b"secret1234", "a", "A", 1, 1, 2)));
    let cut = &good[..good.len() - 12];
    assert!(parse_links(cut).is_err());
}

#[test]
fn encoded_links_parse_back_to_the_same_accounts() {
    let mut a = Draft::blank();
    a.issuer = "Example".into();
    a.name = "alice@example.com".into();
    a.secret = Zeroizing::new(b"12345678901234567890".to_vec());
    let mut b = Draft::blank();
    b.name = "bob".into();
    b.kind = Kind::Hotp;
    b.counter = 9;
    b.digits = 8;
    b.algo = Algo::Sha256;
    b.secret = Zeroizing::new(b"abcdefghijabcdefghij".to_vec());
    let links = encode_links(&[&a, &b], 1, 77);
    assert_eq!(links.len(), 2);
    let joined = links.iter().map(|l| l.as_str()).collect::<Vec<_>>().join("\n");
    let items = parse_links(&joined).unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].draft.issuer, "Example");
    assert_eq!(items[0].draft.name, "alice@example.com");
    assert_eq!(&items[0].draft.secret[..], &a.secret[..]);
    assert_eq!(items[1].draft.name, "bob");
    assert!(matches!(items[1].draft.kind, Kind::Hotp));
    assert_eq!(items[1].draft.counter, 9);
    assert_eq!(items[1].draft.digits, 8);
    assert!(matches!(items[1].draft.algo, Algo::Sha256));
}

#[test]
fn one_link_carries_several_accounts_when_asked() {
    let mut a = Draft::blank();
    a.name = "a".into();
    a.secret = Zeroizing::new(b"secret1234567890".to_vec());
    let b = Draft { name: "b".into(), secret: Zeroizing::new(b"secret0987654321".to_vec()), ..Draft::blank() };
    let links = encode_links(&[&a, &b], 5, 1);
    assert_eq!(links.len(), 1);
    assert_eq!(parse_links(&links[0]).unwrap().len(), 2);
}

#[test]
fn seven_digit_accounts_are_flagged_as_not_exportable() {
    let mut d = Draft::blank();
    d.digits = 7;
    assert!(exportable(&d).is_err());
    d.digits = 6;
    assert!(exportable(&d).is_ok());
}

#[test]
fn four_worst_case_accounts_still_fit_in_one_qr_code() {
    let drafts: Vec<Draft> = (0..4)
        .map(|i| Draft {
            issuer: "A fairly long issuer name".into(),
            name: format!("someone.with.a.long.address.{i}@example-domain.com"),
            secret: Zeroizing::new(vec![0xAB; 64]),
            algo: Algo::Sha512,
            ..Draft::blank()
        })
        .collect();
    let refs: Vec<&Draft> = drafts.iter().collect();
    let links = encode_links(&refs, 4, 1);
    assert_eq!(links.len(), 1);
    let code = qrcode::QrCode::with_error_correction_level(links[0].as_bytes(), qrcode::EcLevel::M);
    assert!(code.is_ok(), "{} bytes", links[0].len());
}

#[test]
fn batch_summary_counts_loaded_and_missing_codes() {
    let mk = |n: usize| -> Vec<Draft> {
        (0..n)
            .map(|i| {
                let mut d = Draft::blank();
                d.name = format!("acct{i}");
                d.secret = Zeroizing::new(vec![i as u8 + 1; 10]);
                d
            })
            .collect()
    };
    let drafts = mk(9);
    let refs: Vec<&Draft> = drafts.iter().collect();
    let links = encode_links(&refs, 4, 99);
    assert_eq!(links.len(), 3);
    let one = batch_summary(&links[0]).unwrap();
    assert_eq!((one.loaded, one.expected, one.accounts, one.missing()), (1, 3, 4, 2));
    let two = batch_summary(&format!("{}\n{}", links[0].as_str(), links[2].as_str())).unwrap();
    assert_eq!((two.loaded, two.missing(), two.accounts), (2, 1, 5));
    let all = batch_summary(&format!("{}\n{}\n{}", links[0].as_str(), links[1].as_str(), links[2].as_str())).unwrap();
    assert_eq!((all.loaded, all.missing(), all.accounts), (3, 0, 9));
    let dup = batch_summary(&format!("{}\n{}", links[0].as_str(), links[0].as_str())).unwrap();
    assert_eq!(dup.loaded, 1);
    assert!(batch_summary("nothing here").is_none());
}
