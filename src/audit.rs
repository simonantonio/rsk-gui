// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use std::collections::HashMap;

use ciborium::value::Value;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::cbor::{self, iv};
use crate::pin::{Token, hmac256};

pub const CTAP_VENDOR: u8 = 0x41;
pub const VENDOR_AUDIT_READ: i64 = 7;
pub const VENDOR_AUDIT_CHECKPOINT: i64 = 8;
pub const VENDOR_AUDIT_CONFIG: i64 = 14;
pub const ENTRY_LEN: usize = 20;
const CKPT_TAG: &[u8] = b"RSK-AUDIT-CKPT-v1";
pub const STATUS_NOT_ALLOWED: u8 = 0x30;

pub type SiteMap = HashMap<[u8; 8], String>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub seq: u32,
    pub uptime_ms: u32,
    pub kind: u8,
    pub aux: u8,
    pub detail: [u8; 8],
    pub repeats: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditLog {
    pub start: u32,
    pub seq_next: u32,
    pub epoch: Vec<u8>,
    pub head: Vec<u8>,
    pub entries: Vec<Entry>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Info,
    Notice,
    Warning,
}

#[derive(Debug, Clone)]
pub struct Described {
    pub title: String,
    pub detail: String,
    pub severity: Severity,
    pub code: String,
}

pub fn event_code(kind: u8) -> &'static str {
    match kind {
        0x01 => "BOOT",
        0x02 => "MAKE_CREDENTIAL",
        0x03 => "GET_ASSERTION",
        0x04 => "RESET",
        0x05 => "PIN_SET",
        0x06 => "PIN_CHANGE",
        0x07 => "PIN_LOCKOUT",
        0x08 => "CFG_MIN_PIN",
        0x09 => "CFG_ENTERPRISE_ATT",
        0x0A => "LOCK_ENGAGE",
        0x0B => "LOCK_RELEASE",
        0x0C => "BACKUP_EXPORT",
        0x0D => "BACKUP_LOAD",
        0x0E => "BACKUP_FINALIZE",
        0x0F => "U2F_REGISTER",
        0x10 => "U2F_AUTH",
        0x11 => "CHECKPOINT",
        0x12 => "ATT_IMPORT",
        0x13 => "ATT_CLEAR",
        0x14 => "CFG_ALWAYS_UV",
        0x15 => "CONFIG_WRITE",
        0x16 => "AUDIT_CFG",
        0x17 => "CFG_EA_RPIDS",
        _ => "UNKNOWN",
    }
}

pub fn site_key(rp_id: &str) -> [u8; 8] {
    site_key_from_hash(&Sha256::digest(rp_id.as_bytes()))
}

pub fn site_key_from_hash(hash: &[u8]) -> [u8; 8] {
    let mut k = [0u8; 8];
    let n = hash.len().min(8);
    k[..n].copy_from_slice(&hash[..n]);
    k
}

fn site_text(e: &Entry, sites: &SiteMap) -> String {
    match sites.get(&e.detail) {
        Some(name) => name.clone(),
        None => format!("site {}", cbor::hex(&e.detail)),
    }
}

fn config_target(aux: u8) -> &'static str {
    match aux {
        0 => "device configuration",
        1 => "hardware profile",
        2 => "LED settings",
        _ => "configuration",
    }
}

pub fn describe(e: &Entry, sites: &SiteMap) -> Described {
    use Severity::*;
    let code = event_code(e.kind).to_string();
    let rep = if e.repeats > 0 {
        format!(" (+{} more)", e.repeats)
    } else {
        String::new()
    };
    let (title, detail, severity): (String, String, Severity) = match e.kind {
        0x01 => ("Key started".into(), "powered up or plugged in".into(), Info),
        0x02 => (
            "Passkey registered".into(),
            site_text(e, sites),
            Info,
        ),
        0x03 => (
            "Passkey sign-in".into(),
            format!("{}{rep}", site_text(e, sites)),
            Info,
        ),
        0x04 => (
            "Factory reset".into(),
            "all credentials were erased; the journal itself survives".into(),
            Warning,
        ),
        0x05 => ("PIN set".into(), String::new(), Notice),
        0x06 => ("PIN changed".into(), String::new(), Notice),
        0x07 => (
            "PIN locked out".into(),
            if e.aux == 0 {
                "all retries used up".into()
            } else {
                "blocked until the key is replugged".into()
            },
            Warning,
        ),
        0x08 => (
            "Minimum PIN length changed".into(),
            format!(
                "now {} characters{}",
                e.aux,
                if e.detail[0] != 0 {
                    ", PIN change forced"
                } else {
                    ""
                }
            ),
            Notice,
        ),
        0x09 => ("Enterprise attestation setting changed".into(), String::new(), Notice),
        0x0A => ("Seed soft-lock engaged".into(), String::new(), Notice),
        0x0B => ("Seed soft-lock released".into(), String::new(), Notice),
        0x0C => ("Seed backup exported".into(), String::new(), Warning),
        0x0D => ("Seed restored from backup".into(), String::new(), Warning),
        0x0E => ("Seed backup window sealed".into(), String::new(), Notice),
        0x0F => ("Security-key (U2F) registration".into(), site_text(e, sites), Info),
        0x10 => (
            "Security-key (U2F) sign-in".into(),
            format!("{}{rep}", site_text(e, sites)),
            Info,
        ),
        0x11 => ("Signed checkpoint taken".into(), String::new(), Info),
        0x12 => ("Attestation identity imported".into(), String::new(), Notice),
        0x13 => ("Attestation identity cleared".into(), String::new(), Notice),
        0x14 => ("Always-require-verification setting changed".into(), String::new(), Notice),
        0x15 => {
            let n = u16::from_le_bytes([e.detail[0], e.detail[1]]);
            let times = if n > 1 {
                format!("{n} writes")
            } else {
                "1 write".to_string()
            };
            (
                format!("Configuration written: {}", config_target(e.aux)),
                times,
                Notice,
            )
        }
        0x16 => (
            if e.aux == 1 {
                "Audit journal turned on".into()
            } else {
                "Audit journal turned off".into()
            },
            if e.aux == 1 {
                String::new()
            } else {
                "nothing is recorded after this entry".into()
            },
            if e.aux == 1 { Notice } else { Warning },
        ),
        0x17 => (
            "Enterprise attestation RP list rewritten".into(),
            if e.aux == 0 {
                "cleared".into()
            } else {
                format!("{} site(s)", e.aux)
            },
            Notice,
        ),
        k => (
            format!("Unknown event 0x{k:02x}"),
            cbor::hex(&e.detail),
            Notice,
        ),
    };
    Described {
        title,
        detail,
        severity,
        code,
    }
}

pub fn fold(epoch: &[u8], entries: &[u8]) -> Vec<u8> {
    let mut h = epoch.to_vec();
    for chunk in entries.chunks(ENTRY_LEN) {
        let mut hasher = Sha256::new();
        hasher.update(&h);
        hasher.update(chunk);
        h = hasher.finalize().to_vec();
    }
    h
}

pub fn parse_entries(raw: &[u8]) -> Vec<Entry> {
    raw.chunks_exact(ENTRY_LEN)
        .map(|e| {
            let mut detail = [0u8; 8];
            detail.copy_from_slice(&e[10..18]);
            Entry {
                seq: u32::from_le_bytes([e[0], e[1], e[2], e[3]]),
                uptime_ms: u32::from_le_bytes([e[4], e[5], e[6], e[7]]),
                kind: e[8],
                aux: e[9],
                detail,
                repeats: u16::from_le_bytes([e[18], e[19]]),
            }
        })
        .collect()
}

pub fn parse_export(v: &Value) -> Result<AuditLog, String> {
    let start = cbor::get(v, 1)
        .and_then(cbor::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or("the journal has no start sequence")?;
    let seq_next = cbor::get(v, 2)
        .and_then(cbor::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or("the journal has no end sequence")?;
    let epoch = cbor::get(v, 3)
        .and_then(cbor::as_bytes)
        .ok_or("the journal has no epoch")?
        .to_vec();
    let raw = cbor::get(v, 4)
        .and_then(cbor::as_bytes)
        .ok_or("the journal has no entries")?;
    if seq_next < start {
        return Err("malformed journal: the window runs backwards".into());
    }
    let want = (seq_next - start) as usize * ENTRY_LEN;
    if raw.len() % ENTRY_LEN != 0 || raw.len() != want {
        return Err("the exported journal length does not match its window - corrupt or truncated".into());
    }
    Ok(AuditLog {
        start,
        seq_next,
        head: fold(&epoch, raw),
        epoch,
        entries: parse_entries(raw),
        enabled: None,
    })
}

pub fn gate(token: Option<&Token>, sub: i64, raw_params: &[u8]) -> Vec<(Value, Value)> {
    let Some(t) = token else { return Vec::new() };
    let mut msg = vec![0xffu8; 32];
    msg.push(CTAP_VENDOR);
    msg.push(sub as u8);
    msg.extend_from_slice(raw_params);
    vec![
        (iv(3), iv(2)),
        (iv(4), cbor::bytes(&hmac256(t.as_ref(), &msg))),
    ]
}

pub fn read_request(token: Option<&Token>) -> Value {
    let mut m = vec![(iv(1), iv(VENDOR_AUDIT_READ))];
    m.extend(gate(token, VENDOR_AUDIT_READ, &[]));
    Value::Map(m)
}

pub fn status_request() -> Value {
    Value::Map(vec![
        (iv(1), iv(VENDOR_AUDIT_CONFIG)),
        (iv(2), Value::Map(vec![(iv(1), iv(2))])),
    ])
}

pub fn parse_status(v: &Value) -> Option<bool> {
    match cbor::get(v, 1) {
        Some(Value::Bool(b)) => Some(*b),
        _ => None,
    }
}

pub fn checkpoint_request(nonce: &[u8], token: Option<&Token>) -> Value {
    let params = Value::Map(vec![(iv(1), cbor::bytes(nonce))]);
    let raw = cbor::encode(&params);
    let mut m = vec![(iv(1), iv(VENDOR_AUDIT_CHECKPOINT)), (iv(2), params)];
    m.extend(gate(token, VENDOR_AUDIT_CHECKPOINT, &raw));
    Value::Map(m)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub fingerprint: String,
    pub attestation_key: String,
    pub signed_head: String,
    pub seq_next: u32,
    pub head_matches_log: bool,
}

pub fn checkpoint_message(head: &[u8], seq_next: u32, nonce: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(CKPT_TAG.len() + head.len() + 4 + nonce.len());
    msg.extend_from_slice(CKPT_TAG);
    msg.extend_from_slice(head);
    msg.extend_from_slice(&seq_next.to_le_bytes());
    msg.extend_from_slice(nonce);
    msg
}

pub fn verify_checkpoint(v: &Value, nonce: &[u8], log: &AuditLog) -> Result<Verified, String> {
    let head = cbor::get(v, 1)
        .and_then(cbor::as_bytes)
        .ok_or("the checkpoint has no chain head")?;
    let seq_next = cbor::get(v, 2)
        .and_then(cbor::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or("the checkpoint has no sequence number")?;
    let sig = cbor::get(v, 3)
        .and_then(cbor::as_bytes)
        .ok_or("the checkpoint has no signature")?;
    let pubkey = cbor::get(v, 4)
        .and_then(cbor::as_bytes)
        .ok_or("the checkpoint has no public key")?;
    let vk = VerifyingKey::from_sec1_bytes(pubkey).map_err(|_| "the attestation key is malformed")?;
    let signature = Signature::from_der(sig).map_err(|_| "the signature is malformed")?;
    let msg = checkpoint_message(head, seq_next, nonce);
    vk.verify(&msg, &signature)
        .map_err(|_| "SIGNATURE INVALID - this key cannot prove its identity, do not trust the journal")?;
    let fp: String = Sha256::digest(pubkey)
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok(Verified {
        fingerprint: fp,
        attestation_key: cbor::hex(pubkey),
        signed_head: cbor::hex(head),
        seq_next,
        head_matches_log: head == log.head.as_slice() && seq_next == log.seq_next,
    })
}

pub fn group_by_boot(entries: &[Entry]) -> Vec<Vec<&Entry>> {
    let mut groups: Vec<Vec<&Entry>> = Vec::new();
    for e in entries {
        if e.kind == 0x01 || groups.is_empty() {
            groups.push(Vec::new());
        }
        if let Some(g) = groups.last_mut() {
            g.push(e);
        }
    }
    groups
}

#[cfg(test)]
#[path = "audit_tests.rs"]
mod tests;
