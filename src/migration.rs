// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use zeroize::Zeroizing;

use crate::oath::{Algo, Kind};
use crate::otpauth::{Draft, percent_decode};

const SCHEME: &str = "otpauth-migration://";

pub struct MigrationItem {
    pub draft: Draft,
    pub skip: Option<String>,
}

fn b64_value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

pub fn base64_decode(input: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut out = Zeroizing::new(Vec::with_capacity(input.len() * 3 / 4));
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for c in input.bytes() {
        if c == b'=' || c.is_ascii_whitespace() {
            continue;
        }
        let v = b64_value(c).ok_or("the link's data is not valid base64")?;
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    if out.is_empty() {
        return Err("the link has no data".into());
    }
    Ok(out)
}

struct Reader<'a> {
    d: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn done(&self) -> bool {
        self.at >= self.d.len()
    }

    fn varint(&mut self) -> Result<u64, String> {
        let mut v: u64 = 0;
        for shift in (0..70).step_by(7) {
            let b = *self.d.get(self.at).ok_or("the export data is cut short")?;
            self.at += 1;
            v |= u64::from(b & 0x7f).checked_shl(shift).unwrap_or(0);
            if b & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err("the export data has a malformed number".into())
    }

    fn bytes(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.at.checked_add(n).filter(|e| *e <= self.d.len());
        let end = end.ok_or("the export data is cut short")?;
        let s = &self.d[self.at..end];
        self.at = end;
        Ok(s)
    }

    fn field(&mut self) -> Result<(u64, Value<'a>), String> {
        let key = self.varint()?;
        let num = key >> 3;
        let v = match key & 7 {
            0 => Value::Varint(self.varint()?),
            1 => {
                self.bytes(8)?;
                Value::Skipped
            }
            2 => {
                let n = usize::try_from(self.varint()?).map_err(|_| "the export data is malformed")?;
                Value::Bytes(self.bytes(n)?)
            }
            5 => {
                self.bytes(4)?;
                Value::Skipped
            }
            _ => return Err("the export data uses an unknown field type".into()),
        };
        Ok((num, v))
    }
}

enum Value<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    Skipped,
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).trim().to_string()
}

fn parse_entry(d: &[u8]) -> Result<MigrationItem, String> {
    let mut r = Reader { d, at: 0 };
    let mut draft = Draft::blank();
    let mut name = String::new();
    let mut issuer = String::new();
    let mut algorithm = 0u64;
    let mut digits = 0u64;
    let mut kind = 0u64;
    while !r.done() {
        match r.field()? {
            (1, Value::Bytes(b)) => draft.secret = Zeroizing::new(b.to_vec()),
            (2, Value::Bytes(b)) => name = text(b),
            (3, Value::Bytes(b)) => issuer = text(b),
            (4, Value::Varint(v)) => algorithm = v,
            (5, Value::Varint(v)) => digits = v,
            (6, Value::Varint(v)) => kind = v,
            (7, Value::Varint(v)) => draft.counter = u32::try_from(v).unwrap_or(0),
            _ => {}
        }
    }
    if issuer.is_empty() {
        if let Some((i, n)) = name.split_once(':') {
            issuer = i.trim().to_string();
            name = n.trim().to_string();
        }
    } else if let Some(rest) = name.strip_prefix(&format!("{issuer}:")) {
        name = rest.trim().to_string();
    }
    draft.issuer = issuer;
    draft.name = name;
    draft.kind = if kind == 1 { Kind::Hotp } else { Kind::Totp };
    let mut skip = None;
    match algorithm {
        0 | 1 => draft.algo = Algo::Sha1,
        2 => draft.algo = Algo::Sha256,
        3 => draft.algo = Algo::Sha512,
        4 => skip = Some("MD5 accounts are not supported by the key".to_string()),
        n => skip = Some(format!("unknown algorithm code {n}")),
    }
    match digits {
        0 | 1 => draft.digits = 6,
        2 => draft.digits = 8,
        n => skip = skip.or(Some(format!("unknown digit-count code {n}"))),
    }
    if draft.secret.is_empty() {
        skip = skip.or(Some("the export carries no secret for this account".to_string()));
    }
    Ok(MigrationItem { draft, skip })
}

fn parse_payload(d: &[u8]) -> Result<Vec<MigrationItem>, String> {
    let mut r = Reader { d, at: 0 };
    let mut items = Vec::new();
    while !r.done() {
        if let (1, Value::Bytes(b)) = r.field()? {
            items.push(parse_entry(b)?);
        }
    }
    Ok(items)
}

pub fn parse_links(input: &str) -> Result<Vec<MigrationItem>, String> {
    let mut items = Vec::new();
    let mut seen = 0usize;
    for token in input.split_whitespace() {
        let Some(rest) = token.strip_prefix(SCHEME) else { continue };
        seen += 1;
        let query = rest.split_once('?').map(|(_, q)| q).unwrap_or("");
        let data = query
            .split('&')
            .find_map(|p| p.strip_prefix("data="))
            .ok_or("a link has no data= part")?;
        let raw = base64_decode(&percent_decode(data))?;
        items.extend(parse_payload(&raw)?);
    }
    if seen == 0 {
        return Err("no otpauth-migration:// link found. Paste the text decoded from the export QR code.".into());
    }
    if items.is_empty() {
        return Err("the export holds no accounts".into());
    }
    Ok(items)
}

#[cfg(test)]
#[path = "migration_tests.rs"]
mod tests;
