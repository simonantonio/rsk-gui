// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use zeroize::Zeroizing;

use crate::ccid::{self, Card, exchange};
use crate::cardpin;
use crate::pgpkey::{self, Kind, SlotKey};

const INS_GET_DATA: u8 = 0xCA;
const INS_PUT_DATA: u8 = 0xDA;
const INS_GENERATE: u8 = 0x47;
const INS_PSO: u8 = 0x2A;
const PW1_SIGN: u8 = 0x81;
const PW3: u8 = 0x83;

const ATTR_ED25519: &[u8] = &[0x16, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01];
const ATTR_CV25519: &[u8] = &[0x12, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01];

struct Slot {
    kind: Kind,
    crt: u8,
    attr_do: u8,
    attr: &'static [u8],
    time_do: u8,
    fpr_do: u8,
}

const SLOTS: [Slot; 3] = [
    Slot { kind: Kind::Sign, crt: 0xB6, attr_do: 0xC1, attr: ATTR_ED25519, time_do: 0xCE, fpr_do: 0xC7 },
    Slot { kind: Kind::Encrypt, crt: 0xB8, attr_do: 0xC2, attr: ATTR_CV25519, time_do: 0xCF, fpr_do: 0xC8 },
    Slot { kind: Kind::Auth, crt: 0xA4, attr_do: 0xC3, attr: ATTR_ED25519, time_do: 0xD0, fpr_do: 0xC9 },
];

#[derive(Debug, Clone)]
pub struct MadeKeys {
    pub fingerprint: String,
    pub armored: String,
}

fn unix_now() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

fn app_data(card: &mut dyn Card) -> Result<Vec<u8>, String> {
    get(card, 0x6E)?.ok_or_else(|| "The card would not report its OpenPGP data.".to_string())
}

fn find_deep<'a>(d: &'a [u8], want: u8) -> Option<&'a [u8]> {
    let mut rest = d;
    while rest.len() >= 2 {
        let tag = rest[0];
        let tl = if tag & 0x1F == 0x1F { 2 } else { 1 };
        let lb = *rest.get(tl)?;
        let (len, hdr) = match lb {
            0x81 => (*rest.get(tl + 1)? as usize, tl + 2),
            0x82 => ((((*rest.get(tl + 1)?) as usize) << 8) | *rest.get(tl + 2)? as usize, tl + 3),
            n => (n as usize, tl + 1),
        };
        let body = rest.get(hdr..hdr + len)?;
        if tl == 1 && tag == want {
            return Some(body);
        }
        if tl == 1 && matches!(tag, 0x6E | 0x73) {
            if let Some(found) = find_deep(body, want) {
                return Some(found);
            }
        }
        rest = &rest[hdr + len..];
    }
    None
}

fn get(card: &mut dyn Card, tag: u8) -> Result<Option<Vec<u8>>, String> {
    let r = ccid::exchange_chained(
        card,
        &ccid::apdu(0x00, INS_GET_DATA, 0x00, tag, &[]),
        &[0x00, 0xC0, 0x00, 0x00],
    )?;
    Ok(r.ok().then_some(r.data))
}

fn put(card: &mut dyn Card, tag: u8, data: &[u8]) -> Result<(), String> {
    let r = exchange(card, &ccid::apdu(0x00, INS_PUT_DATA, 0x00, tag, data))?;
    if r.ok() {
        Ok(())
    } else {
        Err(format!("The key refused a write to data object {tag:02X} ({:04X}).", r.sw))
    }
}

fn tlv_find<'a>(mut d: &'a [u8], want: &[u8]) -> Option<&'a [u8]> {
    while d.len() >= 2 {
        let tag_len = if d[0] & 0x1F == 0x1F { 2 } else { 1 };
        if d.len() < tag_len + 1 {
            return None;
        }
        let tag = &d[..tag_len];
        let (len, hdr) = match d[tag_len] {
            0x81 if d.len() > tag_len + 1 => (d[tag_len + 1] as usize, tag_len + 2),
            0x82 if d.len() > tag_len + 2 => {
                (((d[tag_len + 1] as usize) << 8) | d[tag_len + 2] as usize, tag_len + 3)
            }
            n => (n as usize, tag_len + 1),
        };
        let body = d.get(hdr..hdr + len)?;
        if tag == want {
            return Some(body);
        }
        d = &d[hdr + len..];
    }
    None
}

fn public_from(reply: &[u8]) -> Result<[u8; 32], String> {
    let inner = tlv_find(reply, &[0x7F, 0x49]).ok_or("the key did not return a public key")?;
    let point = tlv_find(inner, &[0x86]).ok_or("the public key had no point")?;
    let raw = match point.len() {
        32 => point,
        33 if point[0] == 0x40 => &point[1..],
        n => return Err(format!("unexpected public key size {n}")),
    };
    let mut out = [0u8; 32];
    out.copy_from_slice(raw);
    Ok(out)
}

fn read_public(card: &mut dyn Card, crt: u8, p1: u8) -> Result<[u8; 32], String> {
    let r = exchange(card, &ccid::apdu(0x00, INS_GENERATE, p1, 0x00, &[crt, 0x00]))?;
    if !r.ok() {
        return Err(format!("The key would not give up that public key ({:04X}).", r.sw));
    }
    public_from(&r.data)
}

fn user_signer<'a>(
    card: &'a mut dyn Card,
    user_pin: &'a str,
) -> impl FnMut(&[u8; 64]) -> Result<[u8; 64], String> + 'a {
    move |digest: &[u8; 64]| {
        cardpin::pgp_verify(card, PW1_SIGN, user_pin, "user PIN")?;
        let r = exchange(card, &ccid::apdu(0x00, INS_PSO, 0x9E, 0x9A, digest))?;
        if !r.ok() {
            return Err(match r.sw {
                0x6982 => "The key wanted a touch to sign and did not get one.".into(),
                sw => format!("The key would not sign ({sw:04X})."),
            });
        }
        r.data
            .as_slice()
            .try_into()
            .map_err(|_| format!("The key returned a {}-byte signature, expected 64.", r.data.len()))
    }
}

fn assemble(
    card: &mut dyn Card,
    keys: &[SlotKey; 3],
    uid: &str,
    user_pin: &str,
) -> Result<MadeKeys, String> {
    let now = unix_now();
    let fingerprint = pgpkey::hex(&pgpkey::fingerprint(&keys[0]));
    let mut signer = user_signer(card, user_pin);
    let block = pgpkey::build_public_key(keys, uid, now, &mut signer)?;
    Ok(MadeKeys { fingerprint, armored: pgpkey::armor(&block) })
}

pub fn generate(
    card: &mut dyn Card,
    name: &str,
    email: &str,
    admin_pin: &str,
    user_pin: &str,
    replace_existing: bool,
) -> Result<MadeKeys, String> {
    let uid = pgpkey::uid_string(name, email)?;
    cardpin::pgp_start(card)?;
    let app = app_data(card)?;
    if let Some(fprs) = find_deep(&app, 0xC5) {
        let any = fprs.iter().take(60).any(|b| *b != 0);
        if any && !replace_existing {
            return Err("This card already has keys. Tick the box to replace them.".into());
        }
    }
    cardpin::pgp_verify(card, PW3, admin_pin, "admin PIN")?;
    for s in &SLOTS {
        put(card, s.attr_do, s.attr)?;
    }
    let now = unix_now();
    let mut keys = Vec::with_capacity(3);
    for s in &SLOTS {
        let public = read_public(card, s.crt, 0x80)?;
        keys.push(SlotKey { kind: s.kind, created: now, public });
    }
    let keys: [SlotKey; 3] = keys.try_into().map_err(|_| "internal error".to_string())?;
    for (s, k) in SLOTS.iter().zip(keys.iter()) {
        put(card, s.time_do, &k.created.to_be_bytes())?;
        put(card, s.fpr_do, &pgpkey::fingerprint(k))?;
    }
    assemble(card, &keys, &uid, user_pin)
}

pub fn export(card: &mut dyn Card, name: &str, email: &str, user_pin: &str) -> Result<MadeKeys, String> {
    let uid = pgpkey::uid_string(name, email)?;
    cardpin::pgp_start(card)?;
    let app = app_data(card)?;
    for s in &SLOTS {
        let attr = find_deep(&app, s.attr_do).unwrap_or_default();
        if attr != s.attr {
            return Err("This card's keys are not Ed25519 / Curve25519. Export those with gpg: `gpg --card-status` then `gpg --export`.".into());
        }
    }
    let times = find_deep(&app, 0xCD).ok_or("The card did not report when its keys were made.")?;
    let fprs = find_deep(&app, 0xC5).ok_or("The card did not report its key fingerprints.")?;
    if times.len() < 12 || fprs.len() < 60 {
        return Err("The card's key records look incomplete.".into());
    }
    let mut keys = Vec::with_capacity(3);
    for (i, s) in SLOTS.iter().enumerate() {
        let public = read_public(card, s.crt, 0x81)?;
        let created = u32::from_be_bytes([times[i * 4], times[i * 4 + 1], times[i * 4 + 2], times[i * 4 + 3]]);
        let key = SlotKey { kind: s.kind, created, public };
        if pgpkey::fingerprint(&key)[..] != fprs[i * 20..i * 20 + 20] {
            return Err("The card's stored fingerprints don't match its keys and creation times, so a public key can't be rebuilt reliably. Use gpg to export it.".into());
        }
        keys.push(key);
    }
    let keys: [SlotKey; 3] = keys.try_into().map_err(|_| "internal error".to_string())?;
    assemble(card, &keys, &uid, user_pin)
}

pub fn zeroizing(s: &str) -> Zeroizing<String> {
    Zeroizing::new(s.to_string())
}
