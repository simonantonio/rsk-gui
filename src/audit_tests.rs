// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use p256::ecdsa::SigningKey;
use p256::ecdsa::signature::Signer;
use zeroize::Zeroizing;

use super::*;

fn raw_entry(seq: u32, ms: u32, kind: u8, aux: u8, detail: [u8; 8], repeats: u16) -> Vec<u8> {
    let mut e = Vec::new();
    e.extend_from_slice(&seq.to_le_bytes());
    e.extend_from_slice(&ms.to_le_bytes());
    e.push(kind);
    e.push(aux);
    e.extend_from_slice(&detail);
    e.extend_from_slice(&repeats.to_le_bytes());
    assert_eq!(e.len(), ENTRY_LEN);
    e
}

fn export(start: u32, seq_next: u32, epoch: &[u8], raw: &[u8]) -> Value {
    Value::Map(vec![
        (iv(1), iv(start as i64)),
        (iv(2), iv(seq_next as i64)),
        (iv(3), cbor::bytes(epoch)),
        (iv(4), cbor::bytes(raw)),
    ])
}

#[test]
fn entry_layout_matches_the_documented_record() {
    let site = [1, 2, 3, 4, 5, 6, 7, 8];
    let raw = raw_entry(72, 3400, 0x03, 0, site, 128);
    let e = &parse_entries(&raw)[0];
    assert_eq!(e.seq, 72);
    assert_eq!(e.uptime_ms, 3400);
    assert_eq!(e.kind, 3);
    assert_eq!(e.detail, site);
    assert_eq!(e.repeats, 128);
}

#[test]
fn export_parses_and_refolds_the_head() {
    let mut raw = raw_entry(0, 10, 0x01, 0, [0; 8], 0);
    raw.extend(raw_entry(1, 20, 0x05, 0, [0; 8], 0));
    let epoch = [0xAAu8; 32];
    let log = parse_export(&export(0, 2, &epoch, &raw)).unwrap();
    assert_eq!(log.entries.len(), 2);
    let mut h = epoch.to_vec();
    for c in raw.chunks(ENTRY_LEN) {
        let mut hasher = Sha256::new();
        hasher.update(&h);
        hasher.update(c);
        h = hasher.finalize().to_vec();
    }
    assert_eq!(log.head, h);
}

#[test]
fn malformed_exports_are_refused() {
    let raw = raw_entry(0, 1, 1, 0, [0; 8], 0);
    assert!(parse_export(&export(0, 2, &[0; 32], &raw)).is_err());
    assert!(parse_export(&export(5, 3, &[0; 32], &raw)).is_err());
    assert!(parse_export(&export(0, 1, &[0; 32], &raw[..19])).is_err());
    assert!(parse_export(&Value::Map(vec![])).is_err());
}

#[test]
fn descriptions_are_human_readable_and_resolve_known_sites() {
    let mut sites = SiteMap::new();
    sites.insert(site_key("example.com"), "example.com".to_string());
    let hit = Entry {
        seq: 1,
        uptime_ms: 0,
        kind: 0x03,
        aux: 0,
        detail: site_key("example.com"),
        repeats: 4,
    };
    let d = describe(&hit, &sites);
    assert_eq!(d.title, "Passkey sign-in");
    assert!(d.detail.contains("example.com"));
    assert!(d.detail.contains("+4 more"));
    let miss = Entry {
        detail: [9; 8],
        ..hit.clone()
    };
    assert!(describe(&miss, &sites).detail.starts_with("site 0909"));
    let lock = Entry {
        kind: 0x07,
        aux: 1,
        ..hit.clone()
    };
    let d = describe(&lock, &sites);
    assert_eq!(d.severity, Severity::Warning);
    assert!(d.detail.contains("replugged"));
    let unknown = Entry { kind: 0x99, ..hit };
    assert!(describe(&unknown, &sites).title.contains("0x99"));
}

#[test]
fn config_write_reads_its_own_repeat_counter() {
    let mut detail = [0u8; 8];
    detail[..2].copy_from_slice(&300u16.to_le_bytes());
    let e = Entry {
        seq: 1,
        uptime_ms: 0,
        kind: 0x15,
        aux: 2,
        detail,
        repeats: 0,
    };
    let d = describe(&e, &SiteMap::new());
    assert!(d.title.contains("LED"));
    assert_eq!(d.detail, "300 writes");
}

#[test]
fn boots_split_the_list_into_sessions() {
    let mut raw = Vec::new();
    for (i, k) in [0x01u8, 0x03, 0x01, 0x03, 0x03].iter().enumerate() {
        raw.extend(raw_entry(i as u32, i as u32, *k, 0, [0; 8], 0));
    }
    let entries = parse_entries(&raw);
    let g = group_by_boot(&entries);
    assert_eq!(g.len(), 2);
    assert_eq!(g[0].len(), 2);
    assert_eq!(g[1].len(), 3);
}

#[test]
fn gate_signs_ff_prefix_vendor_subcommand_and_params() {
    let token: Token = Zeroizing::new([3u8; 32]);
    let g = gate(Some(&token), VENDOR_AUDIT_READ, &[]);
    let mut msg = vec![0xffu8; 32];
    msg.extend_from_slice(&[0x41, 7]);
    let want = hmac256(&[3u8; 32], &msg);
    assert_eq!(cbor::as_bytes(&g[1].1).unwrap(), &want[..]);
    assert!(gate(None, 7, &[]).is_empty());
}

#[test]
fn checkpoint_signature_is_checked_against_the_fresh_nonce() {
    let sk = SigningKey::from_bytes(&[0x11u8; 32].into()).unwrap();
    let pubkey = sk.verifying_key().to_sec1_point(false).as_bytes().to_vec();
    let mut raw = raw_entry(0, 1, 1, 0, [0; 8], 0);
    raw.extend(raw_entry(1, 2, 5, 0, [0; 8], 0));
    let log = parse_export(&export(0, 2, &[0; 32], &raw)).unwrap();
    let nonce = [5u8; 16];
    let msg = checkpoint_message(&log.head, 2, &nonce);
    let sig: p256::ecdsa::Signature = sk.sign(&msg);
    let reply = Value::Map(vec![
        (iv(1), cbor::bytes(&log.head)),
        (iv(2), iv(2)),
        (iv(3), cbor::bytes(sig.to_der().as_bytes())),
        (iv(4), cbor::bytes(&pubkey)),
    ]);
    let ok = verify_checkpoint(&reply, &nonce, &log).unwrap();
    assert!(ok.head_matches_log);
    assert_eq!(ok.fingerprint.len(), 16);
    assert!(verify_checkpoint(&reply, &[6u8; 16], &log).is_err());
    let moved = AuditLog {
        head: vec![1; 32],
        ..log.clone()
    };
    assert!(!verify_checkpoint(&reply, &nonce, &moved).unwrap().head_matches_log);
}
