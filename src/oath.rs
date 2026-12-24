// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use crate::ccid::{self, Card, Reply, exchange, exchange_chained};
use crate::otpauth::Draft;

pub const OATH_AID: &[u8] = &[0xA0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x01];

const INS_PUT: u8 = 0x01;
const INS_DELETE: u8 = 0x02;
const INS_LIST: u8 = 0xA1;
const INS_CALCULATE: u8 = 0xA2;
const INS_CALC_ALL: u8 = 0xA4;
const INS_SEND_REMAINING: u8 = 0xA5;
const INS_VERIFY_PIN: u8 = 0xB2;
const INS_SET_PIN: u8 = 0xB4;
const INS_EXPORT: u8 = 0xB6;
const TAG_PASSWORD: u8 = 0x80;

const TAG_NAME: u8 = 0x71;
const TAG_NAME_LIST: u8 = 0x72;
const TAG_KEY: u8 = 0x73;
const TAG_CHALLENGE: u8 = 0x74;
const TAG_RESPONSE_TRUNC: u8 = 0x76;
const TAG_NO_RESPONSE: u8 = 0x77;
const TAG_PROPERTY: u8 = 0x78;
const TAG_VERSION: u8 = 0x79;
const TAG_IMF: u8 = 0x7A;
const TAG_TOUCH_RESPONSE: u8 = 0x7C;

const TYPE_HOTP: u8 = 0x10;
const TYPE_TOTP: u8 = 0x20;
const PROP_TOUCH: u8 = 0x02;
const LIST_PROP_TOUCH: u8 = 0x01;

pub const NAME_MAX: usize = 64;
pub const SECRET_MIN: usize = 14;
pub const SECRET_MAX: usize = 64;
pub const DEFAULT_PERIOD: u32 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Totp,
    Hotp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algo {
    Sha1,
    Sha256,
    Sha512,
}

impl Algo {
    pub fn parse(s: &str) -> Option<Algo> {
        match s.trim().to_ascii_uppercase().as_str() {
            "SHA1" | "SHA-1" => Some(Algo::Sha1),
            "SHA256" | "SHA-256" => Some(Algo::Sha256),
            "SHA512" | "SHA-512" => Some(Algo::Sha512),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Algo::Sha1 => "SHA1",
            Algo::Sha256 => "SHA256",
            Algo::Sha512 => "SHA512",
        }
    }

    fn nibble(self) -> u8 {
        match self {
            Algo::Sha1 => 0x01,
            Algo::Sha256 => 0x02,
            Algo::Sha512 => 0x03,
        }
    }

    fn from_nibble(n: u8) -> Option<Algo> {
        match n {
            0x01 => Some(Algo::Sha1),
            0x02 => Some(Algo::Sha256),
            0x03 => Some(Algo::Sha512),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OathErr {
    Locked,
    TouchDenied,
    NotFound,
    Rejected(String),
    Full,
    NoPin,
    BadPin,
    PinSet,
    NoExport,
    Card(String),
}

impl std::fmt::Display for OathErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OathErr::Locked => write!(
                f,
                "The OATH applet is protected by an access code. This app does not handle access codes: use ykman oath access, or remove the code."
            ),
            OathErr::TouchDenied => write!(
                f,
                "Touch was not given in time, so no code was produced."
            ),
            OathErr::NotFound => write!(f, "The key has no account with that name."),
            OathErr::Rejected(m) => write!(f, "The key rejected the request: {m}"),
            OathErr::Full => write!(f, "The key cannot store any more OATH accounts (255 maximum)."),
            OathErr::NoPin => write!(f, "No OATH PIN is set on this key yet."),
            OathErr::BadPin => write!(
                f,
                "That OATH PIN was wrong. The key counts wrong attempts and locks the PIN when they run out, so stop and check it before trying again."
            ),
            OathErr::PinSet => write!(f, "An OATH PIN is already set on this key."),
            OathErr::NoExport => write!(
                f,
                "This key's firmware has no export command. It needs the RS-Key fork built with the oath-export feature."
            ),
            OathErr::Card(m) => write!(f, "{m}"),
        }
    }
}

impl From<String> for OathErr {
    fn from(s: String) -> Self {
        OathErr::Card(s)
    }
}

pub fn parse_tlvs(mut d: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    while d.len() >= 2 {
        let tag = d[0];
        let (len, hdr) = match d[1] {
            0x81 if d.len() >= 3 => (d[2] as usize, 3),
            0x82 if d.len() >= 4 => (((d[2] as usize) << 8) | d[3] as usize, 4),
            n if n < 0x80 => (n as usize, 2),
            _ => break,
        };
        if d.len() < hdr + len {
            break;
        }
        out.push((tag, &d[hdr..hdr + len]));
        d = &d[hdr + len..];
    }
    out
}

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if value.len() < 0x80 {
        out.push(value.len() as u8);
    } else {
        out.push(0x81);
        out.push(value.len() as u8);
    }
    out.extend_from_slice(value);
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    pub version: Option<(u8, u8, u8)>,
    pub locked: bool,
}

pub fn parse_select(data: &[u8]) -> Info {
    let mut info = Info {
        version: None,
        locked: false,
    };
    for (tag, val) in parse_tlvs(data) {
        match tag {
            TAG_VERSION if val.len() == 3 => info.version = Some((val[0], val[1], val[2])),
            TAG_CHALLENGE => info.locked = true,
            _ => {}
        }
    }
    info
}

pub fn select(card: &mut dyn Card) -> Result<Info, OathErr> {
    let r = exchange(card, &ccid::select_apdu(OATH_AID))?;
    match r.sw {
        ccid::SW_OK => Ok(parse_select(&r.data)),
        0x6A82 => Err(OathErr::Rejected(
            "this key does not have the OATH applet enabled".into(),
        )),
        sw => Err(OathErr::Card(format!("SELECT OATH failed ({sw:04X})"))),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub raw_name: Vec<u8>,
    pub issuer: Option<String>,
    pub label: String,
    pub kind: Kind,
    pub algo: Algo,
    pub period: u32,
    pub touch: bool,
}

impl Account {
    pub fn display(&self) -> String {
        match &self.issuer {
            Some(i) => format!("{i} ({})", self.label),
            None => self.label.clone(),
        }
    }

    pub fn full_name(&self) -> String {
        String::from_utf8_lossy(&self.raw_name).into_owned()
    }
}

pub fn parse_name(raw: &[u8], kind: Kind) -> (u32, Option<String>, String) {
    let full = String::from_utf8_lossy(raw).into_owned();
    let mut period = DEFAULT_PERIOD;
    let mut rest = full.as_str();
    if kind == Kind::Totp
        && let Some((p, tail)) = rest.split_once('/')
        && !p.is_empty()
        && p.bytes().all(|b| b.is_ascii_digit())
        && let Ok(n) = p.parse::<u32>()
        && n > 0
    {
        period = n;
        rest = tail;
    }
    match rest.split_once(':') {
        Some((issuer, label)) if !issuer.is_empty() => {
            (period, Some(issuer.to_string()), label.to_string())
        }
        _ => (period, None, rest.to_string()),
    }
}

pub fn encode_name(issuer: &str, name: &str, kind: Kind, period: u32) -> String {
    let mut out = String::new();
    if kind == Kind::Totp && period != DEFAULT_PERIOD {
        out.push_str(&format!("{period}/"));
    }
    if !issuer.is_empty() {
        out.push_str(issuer);
        out.push(':');
    }
    out.push_str(name);
    out
}

pub fn parse_list(data: &[u8], extended: bool) -> Vec<Account> {
    parse_tlvs(data)
        .into_iter()
        .filter(|(t, v)| *t == TAG_NAME_LIST && v.len() >= 2)
        .filter_map(|(_, v)| {
            let kind = match v[0] & 0xF0 {
                TYPE_TOTP => Kind::Totp,
                TYPE_HOTP => Kind::Hotp,
                _ => return None,
            };
            let algo = Algo::from_nibble(v[0] & 0x0F)?;
            let (name, props) = if extended && v.len() >= 3 {
                (&v[1..v.len() - 1], v[v.len() - 1])
            } else {
                (&v[1..], 0)
            };
            let (period, issuer, label) = parse_name(name, kind);
            Some(Account {
                raw_name: name.to_vec(),
                issuer,
                label,
                kind,
                algo,
                period,
                touch: props & LIST_PROP_TOUCH != 0,
            })
        })
        .collect()
}

fn check_sw(r: &Reply, locked_hint: bool) -> Result<(), OathErr> {
    match r.sw {
        ccid::SW_OK => Ok(()),
        0x6982 if locked_hint => Err(OathErr::Locked),
        0x6982 => Err(OathErr::TouchDenied),
        0x6984 => Err(OathErr::NotFound),
        0x6A84 => Err(OathErr::Full),
        0x6A80 | 0x6700 => Err(OathErr::Rejected(format!("status {:04X}", r.sw))),
        sw => Err(OathErr::Card(format!("the key answered {sw:04X}"))),
    }
}

pub fn list(card: &mut dyn Card, locked: bool) -> Result<Vec<Account>, OathErr> {
    if locked {
        return Err(OathErr::Locked);
    }
    let ext = exchange_chained(
        card,
        &ccid::apdu(0x00, INS_LIST, 0x00, 0x00, &[0x01]),
        &[0x00, INS_SEND_REMAINING, 0x00, 0x00],
    )?;
    if ext.ok() {
        return Ok(parse_list(&ext.data, true));
    }
    let plain = exchange_chained(
        card,
        &ccid::apdu(0x00, INS_LIST, 0x00, 0x00, &[]),
        &[0x00, INS_SEND_REMAINING, 0x00, 0x00],
    )?;
    check_sw(&plain, locked)?;
    Ok(parse_list(&plain.data, false))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    Code { digits: u8, truncated: u32 },
    NeedsTouch { digits: u8 },
    NeedsClick { digits: u8 },
    Unavailable,
}

pub fn render_code(truncated: u32, digits: u8) -> String {
    let modulus = 10u64.pow(u32::from(digits.clamp(1, 10)));
    let n = u64::from(truncated & 0x7FFF_FFFF) % modulus;
    format!("{:0width$}", n, width = digits as usize)
}

pub fn challenge(unix_secs: u64, period: u32) -> [u8; 8] {
    (unix_secs / u64::from(period.max(1))).to_be_bytes()
}

pub fn parse_calc_all(data: &[u8]) -> Vec<(Vec<u8>, Slot)> {
    let tlvs = parse_tlvs(data);
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < tlvs.len() {
        let (tag, name) = tlvs[i];
        if tag != TAG_NAME {
            i += 1;
            continue;
        }
        let (rtag, rval) = tlvs[i + 1];
        let slot = match rtag {
            TAG_RESPONSE_TRUNC if rval.len() == 5 => Slot::Code {
                digits: rval[0],
                truncated: u32::from_be_bytes([rval[1], rval[2], rval[3], rval[4]]),
            },
            TAG_NO_RESPONSE if !rval.is_empty() => Slot::NeedsClick { digits: rval[0] },
            TAG_TOUCH_RESPONSE if !rval.is_empty() => Slot::NeedsTouch { digits: rval[0] },
            _ => Slot::Unavailable,
        };
        out.push((name.to_vec(), slot));
        i += 2;
    }
    out
}

pub fn calc_all(
    card: &mut dyn Card,
    locked: bool,
    unix_secs: u64,
) -> Result<Vec<(Vec<u8>, Slot)>, OathErr> {
    if locked {
        return Err(OathErr::Locked);
    }
    let data = tlv(TAG_CHALLENGE, &challenge(unix_secs, DEFAULT_PERIOD));
    let r = exchange_chained(
        card,
        &ccid::apdu(0x00, INS_CALC_ALL, 0x00, 0x01, &data),
        &[0x00, INS_SEND_REMAINING, 0x00, 0x00],
    )?;
    check_sw(&r, locked)?;
    Ok(parse_calc_all(&r.data))
}

pub fn calculate(
    card: &mut dyn Card,
    locked: bool,
    raw_name: &[u8],
    challenge: &[u8],
) -> Result<(u8, u32), OathErr> {
    if locked {
        return Err(OathErr::Locked);
    }
    let mut data = tlv(TAG_NAME, raw_name);
    data.extend(tlv(TAG_CHALLENGE, challenge));
    let r = exchange(card, &ccid::apdu(0x00, INS_CALCULATE, 0x00, 0x01, &data))?;
    check_sw(&r, locked)?;
    let (tag, val) = parse_tlvs(&r.data)
        .into_iter()
        .next()
        .ok_or_else(|| OathErr::Card("empty CALCULATE answer".into()))?;
    if tag != TAG_RESPONSE_TRUNC || val.len() != 5 {
        return Err(OathErr::Card("unexpected CALCULATE answer".into()));
    }
    Ok((val[0], u32::from_be_bytes([val[1], val[2], val[3], val[4]])))
}

pub fn delete(card: &mut dyn Card, locked: bool, raw_name: &[u8]) -> Result<(), OathErr> {
    if locked {
        return Err(OathErr::Locked);
    }
    let r = exchange(
        card,
        &ccid::apdu(0x00, INS_DELETE, 0x00, 0x00, &tlv(TAG_NAME, raw_name)),
    )?;
    check_sw(&r, locked)
}

pub fn validate_draft(d: &Draft) -> Result<String, String> {
    if d.name.trim().is_empty() {
        return Err("The account name is required.".into());
    }
    let name = encode_name(d.issuer.trim(), d.name.trim(), d.kind, d.period);
    if name.len() > NAME_MAX {
        return Err(format!(
            "The stored name '{name}' is {} bytes; the key allows {NAME_MAX}.",
            name.len()
        ));
    }
    if d.secret.is_empty() {
        return Err("The secret is required.".into());
    }
    if d.secret.len() > SECRET_MAX {
        return Err(format!(
            "The secret is {} bytes; the key accepts at most {SECRET_MAX}.",
            d.secret.len()
        ));
    }
    if !(6..=8).contains(&d.digits) {
        return Err("Digits must be 6, 7 or 8.".into());
    }
    if d.kind == Kind::Totp && d.period == 0 {
        return Err("The period must be at least 1 second.".into());
    }
    Ok(name)
}

pub fn put_data(d: &Draft) -> Result<Vec<u8>, String> {
    let name = validate_draft(d)?;
    let mut key = zeroize::Zeroizing::new(Vec::with_capacity(SECRET_MAX + 2));
    let ty = match d.kind {
        Kind::Totp => TYPE_TOTP,
        Kind::Hotp => TYPE_HOTP,
    };
    key.push(ty | d.algo.nibble());
    key.push(d.digits);
    key.extend_from_slice(&d.secret);
    while key.len() < SECRET_MIN + 2 {
        key.push(0);
    }
    let mut data = tlv(TAG_NAME, name.as_bytes());
    data.extend(tlv(TAG_KEY, &key));
    if d.touch {
        data.extend_from_slice(&[TAG_PROPERTY, PROP_TOUCH]);
    }
    if d.kind == Kind::Hotp && d.counter > 0 {
        data.extend(tlv(TAG_IMF, &d.counter.to_be_bytes()));
    }
    Ok(data)
}

pub fn put(card: &mut dyn Card, locked: bool, d: &Draft) -> Result<String, OathErr> {
    if locked {
        return Err(OathErr::Locked);
    }
    let name = validate_draft(d).map_err(OathErr::Rejected)?;
    let data = put_data(d).map_err(OathErr::Rejected)?;
    if data.len() > 250 {
        return Err(OathErr::Rejected("the account data is too large".into()));
    }
    let r = exchange(card, &ccid::apdu(0x00, INS_PUT, 0x00, 0x00, &data))?;
    check_sw(&r, locked)?;
    Ok(name)
}

pub fn set_pin(card: &mut dyn Card, locked: bool, pin: &str) -> Result<(), OathErr> {
    if locked {
        return Err(OathErr::Locked);
    }
    let data = zeroize::Zeroizing::new(tlv(TAG_PASSWORD, pin.as_bytes()));
    let r = exchange(card, &ccid::apdu(0x00, INS_SET_PIN, 0x00, 0x00, &data))?;
    match r.sw {
        0x6985 => Err(OathErr::PinSet),
        _ => check_sw(&r, locked),
    }
}

pub fn verify_pin(card: &mut dyn Card, pin: &str) -> Result<(), OathErr> {
    let data = zeroize::Zeroizing::new(tlv(TAG_PASSWORD, pin.as_bytes()));
    let r = exchange(card, &ccid::apdu(0x00, INS_VERIFY_PIN, 0x00, 0x00, &data))?;
    match r.sw {
        ccid::SW_OK => Ok(()),
        0x6985 => Err(OathErr::NoPin),
        0x6982 => Err(OathErr::BadPin),
        0x6D00 => Err(OathErr::NoExport),
        sw => Err(OathErr::Card(format!("the key answered {sw:04X}"))),
    }
}

pub fn export_arm(card: &mut dyn Card) -> Result<(), OathErr> {
    let r = exchange(card, &ccid::apdu(0x00, INS_EXPORT, 0x00, 0x00, &[]))?;
    match r.sw {
        ccid::SW_OK => Ok(()),
        0x6D00 | 0x6E00 | 0x6A86 => Err(OathErr::NoExport),
        0x6982 => Err(OathErr::TouchDenied),
        sw => Err(OathErr::Card(format!("the key answered {sw:04X}"))),
    }
}

pub fn algo_from_nibble(n: u8) -> Option<Algo> {
    match n {
        0x01 => Some(Algo::Sha1),
        0x02 => Some(Algo::Sha256),
        0x03 => Some(Algo::Sha512),
        _ => None,
    }
}

pub fn parse_export(acct: &Account, data: &[u8]) -> Result<Draft, OathErr> {
    let mut key: Option<&[u8]> = None;
    let mut imf: Option<&[u8]> = None;
    for (tag, val) in parse_tlvs(data) {
        match tag {
            TAG_KEY => key = Some(val),
            TAG_IMF => imf = Some(val),
            _ => {}
        }
    }
    let key = key.ok_or_else(|| OathErr::Card("the export answer had no key".into()))?;
    if key.len() < 3 {
        return Err(OathErr::Card("the export answer was too short".into()));
    }
    let kind = match key[0] & 0xF0 {
        TYPE_HOTP => Kind::Hotp,
        TYPE_TOTP => Kind::Totp,
        _ => return Err(OathErr::Card("unknown account type in the export".into())),
    };
    let algo = algo_from_nibble(key[0] & 0x0F)
        .ok_or_else(|| OathErr::Card("unknown algorithm in the export".into()))?;
    let mut secret = zeroize::Zeroizing::new(key[2..].to_vec());
    if secret.len() == SECRET_MIN {
        while secret.len() > 1 && secret.last() == Some(&0) {
            secret.pop();
        }
    }
    let mut d = Draft::blank();
    d.kind = kind;
    d.algo = algo;
    d.digits = key[1];
    d.secret = secret;
    d.issuer = acct.issuer.clone().unwrap_or_default();
    d.name = acct.label.clone();
    d.period = acct.period;
    d.touch = acct.touch;
    if let Some(i) = imf
        && i.len() >= 4
    {
        let tail = &i[i.len() - 4..];
        d.counter = u32::from_be_bytes([tail[0], tail[1], tail[2], tail[3]]);
    }
    Ok(d)
}

pub fn export_one(card: &mut dyn Card, acct: &Account) -> Result<Draft, OathErr> {
    let data = tlv(TAG_NAME, &acct.raw_name);
    let r = exchange(card, &ccid::apdu(0x00, INS_EXPORT, 0x01, 0x00, &data))?;
    match r.sw {
        ccid::SW_OK => {}
        0x6982 => return Err(OathErr::TouchDenied),
        0x6984 => return Err(OathErr::NotFound),
        sw => return Err(OathErr::Card(format!("the key answered {sw:04X}"))),
    }
    parse_export(acct, &r.data)
}

#[cfg(test)]
#[path = "oath_tests.rs"]
mod tests;
