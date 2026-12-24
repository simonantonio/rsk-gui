// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use super::*;
use crate::ccid::ScriptCard;

fn ok() -> Vec<u8> {
    vec![0x90, 0x00]
}

#[test]
fn piv_pin_change_pads_both_values_with_ff() {
    let mut card = ScriptCard::new(vec![ok(), ok()]);
    change(&mut card, CredKind::PivPin, "123456", "654321ab").unwrap();
    let apdu = &card.sent[1];
    assert_eq!(&apdu[..4], &[0x00, 0x24, 0x00, 0x80]);
    assert_eq!(apdu[4], 16);
    assert_eq!(&apdu[5..13], b"123456\xFF\xFF");
    assert_eq!(&apdu[13..21], b"654321ab");
}

#[test]
fn piv_puk_change_and_unblock_use_the_right_references() {
    let mut card = ScriptCard::new(vec![ok(), ok()]);
    change(&mut card, CredKind::PivPuk, "12345678", "87654321").unwrap();
    assert_eq!(&card.sent[1][..4], &[0x00, 0x24, 0x00, 0x81]);
    let mut card = ScriptCard::new(vec![ok(), ok()]);
    change(&mut card, CredKind::PivUnblock, "12345678", "111111").unwrap();
    assert_eq!(&card.sent[1][..4], &[0x00, 0x2C, 0x00, 0x80]);
}

#[test]
fn a_wrong_piv_pin_reports_the_tries_left() {
    let mut card = ScriptCard::new(vec![ok(), vec![0x63, 0xC2]]);
    let e = change(&mut card, CredKind::PivPin, "000000", "654321").unwrap_err();
    assert!(e.contains("2 tries left"), "{e}");
    let mut card = ScriptCard::new(vec![ok(), vec![0x69, 0x83]]);
    assert!(change(&mut card, CredKind::PivPin, "000000", "654321").unwrap_err().contains("locked"));
}

#[test]
fn bad_new_values_never_reach_the_card() {
    let mut card = ScriptCard::new(vec![]);
    assert!(change(&mut card, CredKind::PivPin, "123456", "12345").is_err());
    assert!(change(&mut card, CredKind::PivPin, "123456", "123456789").is_err());
    assert!(change(&mut card, CredKind::PgpUser, "123456", "12345").is_err());
    assert!(change(&mut card, CredKind::PgpAdmin, "12345678", "1234567").is_err());
    assert!(change(&mut card, CredKind::PgpSetResetCode, "12345678", "1234567").is_err());
    assert!(card.sent.is_empty());
}

#[test]
fn pgp_change_verifies_first_then_sends_old_and_new() {
    let mut card = ScriptCard::new(vec![ok(), vec![0x6A, 0x88], ok(), ok()]);
    change(&mut card, CredKind::PgpUser, "123456", "abcdef12").unwrap();
    assert_eq!(&card.sent[2][..4], &[0x00, 0x20, 0x00, 0x81]);
    assert_eq!(&card.sent[3][..4], &[0x00, 0x24, 0x00, 0x81]);
    assert_eq!(&card.sent[3][5..5 + 14], b"123456abcdef12");
}

#[test]
fn a_wrong_pgp_pin_stops_before_the_change() {
    let mut card = ScriptCard::new(vec![ok(), vec![0x6A, 0x88], vec![0x69, 0x82], vec![0x63, 0xC1]]);
    let e = change(&mut card, CredKind::PgpAdmin, "00000000", "abcdefgh").unwrap_err();
    assert!(e.contains("1 tries left"), "{e}");
    assert_eq!(card.sent.len(), 4);
    assert_eq!(card.sent[3].len(), 5);
}

#[test]
fn a_card_with_kdf_on_is_left_alone() {
    let mut card = ScriptCard::new(vec![ok(), vec![0x81, 0x01, 0x03, 0x90, 0x00]]);
    let e = change(&mut card, CredKind::PgpUser, "123456", "abcdef12").unwrap_err();
    assert!(e.contains("KDF"), "{e}");
    assert_eq!(card.sent.len(), 2);
}

#[test]
fn reset_code_is_written_to_do_d3_after_the_admin_pin() {
    let mut card = ScriptCard::new(vec![ok(), vec![0x6A, 0x88], ok(), ok()]);
    change(&mut card, CredKind::PgpSetResetCode, "12345678", "resetcode").unwrap();
    assert_eq!(&card.sent[2][..4], &[0x00, 0x20, 0x00, 0x83]);
    assert_eq!(&card.sent[3][..4], &[0x00, 0xDA, 0x00, 0xD3]);
    assert_eq!(&card.sent[3][5..5 + 9], b"resetcode");
}

#[test]
fn unblocking_with_the_admin_pin_and_with_the_reset_code() {
    let mut card = ScriptCard::new(vec![ok(), vec![0x6A, 0x88], ok(), ok()]);
    change(&mut card, CredKind::PgpUnblockWithAdmin, "12345678", "newpin12").unwrap();
    assert_eq!(&card.sent[3][..4], &[0x00, 0x2C, 0x02, 0x81]);
    let mut card = ScriptCard::new(vec![ok(), vec![0x6A, 0x88], ok()]);
    change(&mut card, CredKind::PgpUnblockWithResetCode, "resetcode", "newpin12").unwrap();
    assert_eq!(&card.sent[2][..4], &[0x00, 0x2C, 0x00, 0x81]);
    let mut card = ScriptCard::new(vec![ok(), vec![0x6A, 0x88], vec![0x6A, 0x88]]);
    let e = change(&mut card, CredKind::PgpUnblockWithResetCode, "resetcode", "newpin12").unwrap_err();
    assert!(e.contains("No reset code"), "{e}");
}
