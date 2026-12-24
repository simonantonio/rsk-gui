// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use zeroize::Zeroizing;

use crate::ccid::{self, Card, exchange};

const PGP_AID: &[u8] = &[0xD2, 0x76, 0x00, 0x01, 0x24, 0x01];
const INS_GET_DATA: u8 = 0xCA;
const INS_PUT_DATA: u8 = 0xDA;
const INS_VERIFY: u8 = 0x20;
const PW3: u8 = 0x83;

pub const UIF_OFF: u8 = 0x00;
pub const UIF_ON: u8 = 0x01;
pub const UIF_CACHED: u8 = 0x03;
const UIF_BUTTON: u8 = 0x20;
const UIF_DOS: [(u8, u8); 3] = [(0x00, 0xD6), (0x00, 0xD7), (0x00, 0xD8)];
const URL_DO: (u8, u8) = (0x5F, 0x50);
const URL_MAX: usize = 255;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PgpSettings {
    pub touch: [Option<u8>; 3],
    pub url: String,
}

impl PgpSettings {
    pub fn touch_editable(mode: Option<u8>) -> bool {
        matches!(mode, None | Some(UIF_OFF) | Some(UIF_ON))
    }
}

pub fn touch_label(mode: Option<u8>) -> &'static str {
    match mode {
        None => "not supported",
        Some(UIF_OFF) => "off",
        Some(UIF_ON) => "touch every time",
        Some(UIF_CACHED) => "touch, remembered for 15 s",
        Some(2) => "touch every time, permanent",
        Some(4) => "remembered, permanent",
        Some(_) => "unknown",
    }
}

fn select(card: &mut dyn Card) -> Result<(), String> {
    let r = exchange(card, &ccid::select_apdu(PGP_AID))?;
    if r.ok() {
        Ok(())
    } else {
        Err(format!("The OpenPGP applet did not answer ({:04X}). Is it enabled?", r.sw))
    }
}

fn get(card: &mut dyn Card, (p1, p2): (u8, u8)) -> Result<Option<Vec<u8>>, String> {
    let r = exchange(card, &ccid::apdu(0x00, INS_GET_DATA, p1, p2, &[]))?;
    Ok(r.ok().then_some(r.data))
}

fn verify_admin(card: &mut dyn Card, pin: &str) -> Result<(), String> {
    let r = exchange(card, &ccid::apdu(0x00, INS_VERIFY, 0x00, PW3, pin.as_bytes()))?;
    if r.ok() {
        return Ok(());
    }
    if r.sw == 0x6982 {
        if let Ok(q) = exchange(card, &ccid::apdu(0x00, INS_VERIFY, 0x00, PW3, &[])) {
            if q.sw >> 4 == 0x063C {
                let left = q.sw & 0xF;
                return Err(if left == 0 {
                    "That admin PIN was wrong and it is now locked. Only an OpenPGP reset recovers it, and that erases the keys.".into()
                } else {
                    format!("That admin PIN was wrong. {left} tries left before it locks.")
                });
            }
        }
    }
    Err(match r.sw {
        0x6983 => "The admin PIN is locked. Only an OpenPGP reset recovers it, and that erases the keys.".into(),
        sw => format!("The key did not accept the admin PIN ({sw:04X})."),
    })
}

fn put(card: &mut dyn Card, (p1, p2): (u8, u8), data: &[u8]) -> Result<(), String> {
    let r = exchange(card, &ccid::apdu(0x00, INS_PUT_DATA, p1, p2, data))?;
    if r.ok() {
        Ok(())
    } else {
        Err(format!("The key refused the change ({:04X}).", r.sw))
    }
}

pub fn read_settings(card: &mut dyn Card) -> Result<PgpSettings, String> {
    select(card)?;
    let mut out = PgpSettings::default();
    for (i, d) in UIF_DOS.iter().enumerate() {
        out.touch[i] = get(card, *d)?.and_then(|v| v.first().copied());
    }
    out.url = get(card, URL_DO)?
        .map(|v| String::from_utf8_lossy(&v).into_owned())
        .unwrap_or_default();
    Ok(out)
}

pub fn write_touch(card: &mut dyn Card, admin: &str, modes: [u8; 3]) -> Result<(), String> {
    for m in modes {
        if !matches!(m, UIF_OFF | UIF_ON) {
            return Err("Only off and touch-every-time can be set from here. Permanent modes can never be undone, so use gpg for those.".into());
        }
    }
    select(card)?;
    let current = {
        let mut cur = [None; 3];
        for (i, d) in UIF_DOS.iter().enumerate() {
            cur[i] = get(card, *d)?.and_then(|v| v.first().copied());
        }
        cur
    };
    verify_admin(card, admin)?;
    for (i, d) in UIF_DOS.iter().enumerate() {
        if matches!(current[i], Some(2) | Some(4)) {
            continue;
        }
        if current[i] == Some(modes[i]) {
            continue;
        }
        put(card, *d, &[modes[i], UIF_BUTTON])?;
    }
    Ok(())
}

pub fn write_url(card: &mut dyn Card, admin: &str, url: &str) -> Result<(), String> {
    let url = url.trim();
    if url.len() > URL_MAX {
        return Err(format!("The address is {} bytes; the card keeps at most {URL_MAX}.", url.len()));
    }
    if !url.is_empty() && !url.is_ascii() {
        return Err("Use a plain ASCII web address.".into());
    }
    select(card)?;
    verify_admin(card, admin)?;
    put(card, URL_DO, url.as_bytes())
}

pub fn zeroizing(s: &str) -> Zeroizing<String> {
    Zeroizing::new(s.to_string())
}

#[cfg(test)]
#[path = "pgpcard_tests.rs"]
mod tests;
