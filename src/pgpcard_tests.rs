// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use super::*;
use crate::ccid::ScriptCard;

fn ok() -> Vec<u8> {
    vec![0x90, 0x00]
}

fn nf() -> Vec<u8> {
    vec![0x6A, 0x88]
}

#[test]
fn reads_touch_modes_and_url() {
    let mut card = ScriptCard::new(vec![
        ok(),
        vec![0x01, 0x20, 0x90, 0x00],
        vec![0x00, 0x20, 0x90, 0x00],
        vec![0x03, 0x20, 0x90, 0x00],
        [b"https://example.com/key.asc".as_slice(), &[0x90, 0x00]].concat(),
    ]);
    let s = read_settings(&mut card).unwrap();
    assert_eq!(s.touch, [Some(1), Some(0), Some(3)]);
    assert_eq!(s.url, "https://example.com/key.asc");
    assert_eq!(&card.sent[4][..4], &[0x00, 0xCA, 0x5F, 0x50]);
}

#[test]
fn touch_writes_only_what_changed_after_the_admin_pin() {
    let mut card = ScriptCard::new(vec![
        ok(),
        vec![0x00, 0x20, 0x90, 0x00],
        vec![0x00, 0x20, 0x90, 0x00],
        vec![0x00, 0x20, 0x90, 0x00],
        ok(),
        ok(),
    ]);
    write_touch(&mut card, "12345678", [UIF_ON, UIF_OFF, UIF_OFF]).unwrap();
    assert_eq!(&card.sent[4][..4], &[0x00, 0x20, 0x00, 0x83]);
    assert_eq!(&card.sent[5][..4], &[0x00, 0xDA, 0x00, 0xD6]);
    assert_eq!(&card.sent[5][5..7], &[0x01, 0x20]);
    assert_eq!(card.sent.len(), 6);
}

#[test]
fn a_permanent_slot_is_left_alone() {
    let mut card = ScriptCard::new(vec![
        ok(),
        vec![0x02, 0x20, 0x90, 0x00],
        vec![0x00, 0x20, 0x90, 0x00],
        vec![0x00, 0x20, 0x90, 0x00],
        ok(),
    ]);
    write_touch(&mut card, "12345678", [UIF_OFF, UIF_OFF, UIF_OFF]).unwrap();
    assert_eq!(card.sent.len(), 5);
}

#[test]
fn permanent_modes_are_refused_before_touching_the_card() {
    let mut card = ScriptCard::new(vec![]);
    assert!(write_touch(&mut card, "12345678", [2, 0, 0]).is_err());
    assert!(card.sent.is_empty());
}

#[test]
fn a_wrong_admin_pin_reports_tries_and_writes_nothing() {
    let mut card = ScriptCard::new(vec![
        ok(),
        nf(),
        nf(),
        nf(),
        vec![0x69, 0x82],
        vec![0x63, 0xC2],
    ]);
    let e = write_touch(&mut card, "00000000", [UIF_ON, UIF_ON, UIF_ON]).unwrap_err();
    assert!(e.contains("2 tries left"), "{e}");
}

#[test]
fn url_is_checked_then_written_to_5f50() {
    let mut card = ScriptCard::new(vec![ok(), ok(), ok()]);
    write_url(&mut card, "12345678", " https://example.com/k.asc ").unwrap();
    assert_eq!(&card.sent[2][..4], &[0x00, 0xDA, 0x5F, 0x50]);
    assert_eq!(&card.sent[2][5..5 + 25], b"https://example.com/k.asc");
    let mut card = ScriptCard::new(vec![]);
    assert!(write_url(&mut card, "12345678", &"a".repeat(300)).is_err());
    assert!(write_url(&mut card, "12345678", "https://exämple.com").is_err());
}
