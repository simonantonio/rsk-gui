// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use zeroize::Zeroizing;

use super::*;
use crate::ccid::ScriptCard;

fn with_sw(mut data: Vec<u8>, sw: u16) -> Vec<u8> {
    data.extend_from_slice(&sw.to_be_bytes());
    data
}

#[test]
fn select_reads_version_and_flags_an_access_code() {
    let open = [0x79, 3, 5, 7, 4, 0x71, 8, 1, 2, 3, 4, 5, 6, 7, 8];
    let info = parse_select(&open);
    assert_eq!(info.version, Some((5, 7, 4)));
    assert!(!info.locked);
    let mut locked = open.to_vec();
    locked.extend_from_slice(&[0x74, 8, 9, 9, 9, 9, 9, 9, 9, 9, 0x7B, 1, 1]);
    assert!(parse_select(&locked).locked);
}

#[test]
fn tlv_parser_handles_long_lengths_and_truncation() {
    let mut d = vec![0x72, 0x81, 130];
    d.extend(vec![0xAA; 130]);
    d.extend_from_slice(&[0x71, 1, 9]);
    let t = parse_tlvs(&d);
    assert_eq!(t.len(), 2);
    assert_eq!(t[0].1.len(), 130);
    assert_eq!(t[1], (0x71, &[9u8][..]));
    assert!(parse_tlvs(&[0x72, 5, 1]).is_empty());
}

#[test]
fn names_round_trip_with_period_prefix() {
    assert_eq!(encode_name("GitHub", "me@x.io", Kind::Totp, 30), "GitHub:me@x.io");
    assert_eq!(encode_name("", "solo", Kind::Totp, 30), "solo");
    assert_eq!(encode_name("AWS", "root", Kind::Totp, 60), "60/AWS:root");
    assert_eq!(encode_name("AWS", "root", Kind::Hotp, 60), "AWS:root");
    assert_eq!(
        parse_name(b"60/AWS:root", Kind::Totp),
        (60, Some("AWS".into()), "root".into())
    );
    assert_eq!(
        parse_name(b"60/AWS:root", Kind::Hotp),
        (30, Some("60/AWS".into()), "root".into())
    );
    assert_eq!(parse_name(b"plain", Kind::Totp), (30, None, "plain".into()));
    assert_eq!(
        parse_name(b"a:b:c", Kind::Totp),
        (30, Some("a".into()), "b:c".into())
    );
}

#[test]
fn list_parses_types_algorithms_and_touch_property() {
    let mut data = Vec::new();
    for (ty, name, prop) in [
        (0x21u8, "GitHub:me", 0u8),
        (0x22, "AWS:root", 1),
        (0x13, "60/legacy", 0),
    ] {
        let mut v = vec![ty];
        v.extend_from_slice(name.as_bytes());
        v.push(prop);
        data.push(0x72);
        data.push(v.len() as u8);
        data.extend(v);
    }
    let accounts = parse_list(&data, true);
    assert_eq!(accounts.len(), 3);
    assert_eq!(accounts[0].kind, Kind::Totp);
    assert_eq!(accounts[0].algo, Algo::Sha1);
    assert!(!accounts[0].touch);
    assert_eq!(accounts[0].issuer.as_deref(), Some("GitHub"));
    assert_eq!(accounts[1].algo, Algo::Sha256);
    assert!(accounts[1].touch);
    assert_eq!(accounts[2].kind, Kind::Hotp);
    assert_eq!(accounts[2].algo, Algo::Sha512);
    assert_eq!(accounts[2].full_name(), "60/legacy");
}

#[test]
fn list_without_extension_has_no_property_byte() {
    let data = [0x72, 5, 0x21, b'a', b'b', b'c', b'd'];
    let a = parse_list(&data, false);
    assert_eq!(a[0].label, "abcd");
    assert!(!a[0].touch);
}

#[test]
fn list_command_uses_extended_form_and_chains() {
    let first = with_sw(vec![0x72, 3, 0x21, b'a', 1], 0x6101);
    let rest = with_sw(vec![0x72, 3, 0x21, b'b', 0], 0x9000);
    let mut card = ScriptCard::new(vec![first, rest]);
    let accounts = list(&mut card, false).unwrap();
    assert_eq!(accounts.len(), 2);
    assert_eq!(card.sent[0], vec![0x00, 0xA1, 0, 0, 1, 1, 0]);
    assert_eq!(card.sent[1], vec![0x00, 0xA5, 0, 0]);
    assert!(accounts[0].touch);
}

#[test]
fn list_falls_back_to_plain_when_extended_is_refused() {
    let refused = vec![0x6A, 0x80];
    let plain = with_sw(vec![0x72, 4, 0x21, b'a', b'b', b'c'], 0x9000);
    let mut card = ScriptCard::new(vec![refused, plain]);
    let accounts = list(&mut card, false).unwrap();
    assert_eq!(accounts[0].label, "abc");
    assert_eq!(card.sent[1], vec![0x00, 0xA1, 0, 0, 0]);
}

#[test]
fn locked_applet_refuses_every_operation_without_sending() {
    let mut card = ScriptCard::new(vec![]);
    assert_eq!(list(&mut card, true), Err(OathErr::Locked));
    assert_eq!(calc_all(&mut card, true, 0), Err(OathErr::Locked));
    assert_eq!(delete(&mut card, true, b"x"), Err(OathErr::Locked));
    assert!(card.sent.is_empty());
}

#[test]
fn code_rendering_follows_rfc4226_truncation() {
    assert_eq!(render_code(0x4c93cf18, 6), "755224");
    assert_eq!(render_code(0x4c93cf18, 8), "84755224");
    assert_eq!(render_code(5, 6), "000005");
    assert_eq!(render_code(0xFFFF_FFFF, 6), render_code(0x7FFF_FFFF, 6));
}

#[test]
fn challenge_is_big_endian_time_step() {
    assert_eq!(challenge(59, 30), 1u64.to_be_bytes());
    assert_eq!(challenge(1_111_111_109, 30), 37_037_036u64.to_be_bytes());
    assert_eq!(challenge(120, 60), 2u64.to_be_bytes());
}

#[test]
fn calc_all_request_and_reply() {
    let mut reply = Vec::new();
    reply.extend_from_slice(&[0x71, 2, b'a', b'b', 0x76, 5, 6, 0x4c, 0x93, 0xcf, 0x18]);
    reply.extend_from_slice(&[0x71, 2, b'c', b'd', 0x7C, 1, 6]);
    reply.extend_from_slice(&[0x71, 2, b'e', b'f', 0x77, 1, 8]);
    let mut card = ScriptCard::new(vec![with_sw(reply, 0x9000)]);
    let slots = calc_all(&mut card, false, 59).unwrap();
    assert_eq!(slots.len(), 3);
    assert_eq!(
        slots[0].1,
        Slot::Code {
            digits: 6,
            truncated: 0x4c93cf18
        }
    );
    assert_eq!(slots[1].1, Slot::NeedsTouch { digits: 6 });
    assert_eq!(slots[2].1, Slot::NeedsClick { digits: 8 });
    assert_eq!(
        card.sent[0],
        vec![0x00, 0xA4, 0x00, 0x01, 10, 0x74, 8, 0, 0, 0, 0, 0, 0, 0, 1, 0]
    );
}

#[test]
fn calculate_sends_name_then_challenge_and_decodes() {
    let reply = with_sw(vec![0x76, 5, 6, 0x4c, 0x93, 0xcf, 0x18], 0x9000);
    let mut card = ScriptCard::new(vec![reply]);
    let (digits, trunc) = calculate(&mut card, false, b"ab", &[0, 0, 0, 0, 0, 0, 0, 2]).unwrap();
    assert_eq!((digits, trunc), (6, 0x4c93cf18));
    assert_eq!(
        card.sent[0],
        vec![
            0x00, 0xA2, 0, 1, 14, 0x71, 2, b'a', b'b', 0x74, 8, 0, 0, 0, 0, 0, 0, 0, 2, 0
        ]
    );
}

#[test]
fn status_words_map_to_meaningful_errors() {
    let mut card = ScriptCard::new(vec![vec![0x69, 0x82]]);
    assert_eq!(
        calculate(&mut card, false, b"x", &[0; 8]),
        Err(OathErr::TouchDenied)
    );
    let mut card = ScriptCard::new(vec![vec![0x69, 0x84]]);
    assert_eq!(delete(&mut card, false, b"x"), Err(OathErr::NotFound));
    let mut card = ScriptCard::new(vec![vec![0x6A, 0x84]]);
    let mut d = Draft::blank();
    d.name = "n".into();
    d.secret = Zeroizing::new(vec![1; 20]);
    assert_eq!(put(&mut card, false, &d), Err(OathErr::Full));
}

#[test]
fn put_encodes_name_key_touch_and_counter() {
    let mut d = Draft::blank();
    d.issuer = "GitHub".into();
    d.name = "me".into();
    d.secret = Zeroizing::new((1..=20u8).collect());
    d.digits = 8;
    d.algo = Algo::Sha256;
    d.touch = true;
    let data = put_data(&d).unwrap();
    assert_eq!(&data[data.len() - 2..], &[0x78, 0x02]);
    let t = parse_tlvs(&data[..data.len() - 2]);
    assert_eq!(t[0], (0x71, &b"GitHub:me"[..]));
    assert_eq!(t[1].0, 0x73);
    assert_eq!(t[1].1[0], 0x22);
    assert_eq!(t[1].1[1], 8);
    assert_eq!(&t[1].1[2..], &(1..=20u8).collect::<Vec<_>>()[..]);
    assert_eq!(t.len(), 2);
}

#[test]
fn put_pads_short_secrets_and_adds_hotp_counter() {
    let mut d = Draft::blank();
    d.kind = Kind::Hotp;
    d.name = "hot".into();
    d.secret = Zeroizing::new(vec![0xAB; 10]);
    d.counter = 5;
    let data = put_data(&d).unwrap();
    let t = parse_tlvs(&data);
    assert_eq!(t[1].1.len(), 2 + 14);
    assert_eq!(t[1].1[0], 0x11);
    assert!(t[1].1[12..].iter().all(|b| *b == 0));
    assert_eq!(t[2], (0x7A, &[0, 0, 0, 5][..]));
}

#[test]
fn put_totp_with_odd_period_encodes_it_in_the_name() {
    let mut d = Draft::blank();
    d.name = "x".into();
    d.period = 60;
    d.secret = Zeroizing::new(vec![1; 20]);
    let data = put_data(&d).unwrap();
    let t = parse_tlvs(&data);
    assert_eq!(t[0].1, b"60/x");
}

#[test]
fn drafts_are_validated_before_anything_is_sent() {
    let mut d = Draft::blank();
    assert!(validate_draft(&d).is_err());
    d.name = "x".into();
    assert!(validate_draft(&d).is_err());
    d.secret = Zeroizing::new(vec![1; 65]);
    assert!(validate_draft(&d).unwrap_err().contains("at most"));
    d.secret = Zeroizing::new(vec![1; 20]);
    d.name = "n".repeat(70);
    assert!(validate_draft(&d).is_err());
    d.name = "ok".into();
    d.digits = 9;
    assert!(validate_draft(&d).is_err());
    d.digits = 6;
    assert_eq!(validate_draft(&d).unwrap(), "ok");
    let mut card = ScriptCard::new(vec![]);
    d.name = String::new();
    assert!(put(&mut card, false, &d).is_err());
    assert!(card.sent.is_empty());
}
