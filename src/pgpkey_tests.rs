// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use super::*;

#[test]
fn mpi_counts_bits_and_trims_leading_zeros() {
    assert_eq!(mpi(&[0x01]), vec![0, 1, 1]);
    assert_eq!(mpi(&[0x00, 0x00, 0x80, 0x01]), vec![0, 16, 0x80, 0x01]);
    assert_eq!(mpi(&[0x00]), vec![0, 0]);
    let mut p = [0u8; 32];
    p[0] = 0x12;
    let m = point_mpi(&p);
    assert_eq!(&m[..3], &[0x01, 0x07, 0x40]);
    assert_eq!(m.len(), 2 + 33);
}

#[test]
fn crc24_matches_the_rfc_test_vector() {
    assert_eq!(crc24(b""), 0x00B7_04CE);
    assert_eq!(crc24(b"123456789"), 0x0021_CF02);
}

#[test]
fn packet_lengths_use_the_new_format_rules() {
    assert_eq!(packet(6, &[1, 2, 3]), vec![0xC6, 3, 1, 2, 3]);
    let two = packet(6, &vec![0u8; 200]);
    assert_eq!(&two[..3], &[0xC6, 192, 8]);
    let five = packet(6, &vec![0u8; 9000]);
    assert_eq!(&five[..6], &[0xC6, 0xFF, 0, 0, 0x23, 0x28]);
}

#[test]
fn base64_matches_known_vectors() {
    assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    assert_eq!(base64(b"fooba"), "Zm9vYmE=");
    assert_eq!(base64(b"foob"), "Zm9vYg==");
}

#[test]
fn uid_rules() {
    assert_eq!(uid_string(" Ada ", " ada@example.com ").unwrap(), "Ada <ada@example.com>");
    assert_eq!(uid_string("Ada", "").unwrap(), "Ada");
    assert!(uid_string("", "a@b.c").is_err());
    assert!(uid_string("Ada", "not an email").is_err());
}

#[test]
fn the_key_body_has_the_openpgp_eddsa_and_ecdh_layouts() {
    let k = SlotKey { kind: Kind::Sign, created: 0x6000_0000, public: [7; 32] };
    let b = key_body(&k);
    assert_eq!(&b[..6], &[4, 0x60, 0, 0, 0, 22]);
    assert_eq!(b[6] as usize, OID_ED25519.len());
    let e = SlotKey { kind: Kind::Encrypt, created: 1, public: [9; 32] };
    let b = key_body(&e);
    assert_eq!(b[5], 18);
    assert_eq!(&b[b.len() - 4..], &KDF_SHA256_AES128);
}

#[test]
fn the_armor_has_a_crc_line_and_64_column_wrapping() {
    let a = armor(&[0xAB; 200]);
    assert!(a.starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n"));
    assert!(a.trim_end().ends_with("-----END PGP PUBLIC KEY BLOCK-----"));
    let lines: Vec<&str> = a.lines().collect();
    assert!(lines[2].len() == 64);
    assert!(lines[lines.len() - 2].starts_with('='));
}
