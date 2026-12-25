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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchSummary {
    pub loaded: usize,
    pub expected: usize,
    pub accounts: usize,
}

impl BatchSummary {
    pub fn missing(&self) -> usize {
        self.expected.saturating_sub(self.loaded)
    }
}

pub fn batch_summary(input: &str) -> Option<BatchSummary> {
    let mut indexes: Vec<(u64, u64)> = Vec::new();
    let mut accounts = 0usize;
    let mut expected = 0usize;
    for token in input.split_whitespace() {
        let Some(rest) = token.strip_prefix(SCHEME) else { continue };
        let query = rest.split_once('?').map(|(_, q)| q).unwrap_or("");
        let Some(data) = query.split('&').find_map(|p| p.strip_prefix("data=")) else { continue };
        let Ok(raw) = base64_decode(&percent_decode(data)) else { continue };
        let mut r = Reader { d: &raw, at: 0 };
        let (mut size, mut index, mut id) = (1u64, 0u64, 0u64);
        while !r.done() {
            match r.field() {
                Ok((1, Value::Bytes(_))) => accounts += 1,
                Ok((3, Value::Varint(v))) => size = v,
                Ok((4, Value::Varint(v))) => index = v,
                Ok((5, Value::Varint(v))) => id = v,
                Ok(_) => {}
                Err(_) => break,
            }
        }
        expected = expected.max(size as usize);
        if !indexes.contains(&(id, index)) {
            indexes.push((id, index));
        }
    }
    if indexes.is_empty() {
        return None;
    }
    Some(BatchSummary { loaded: indexes.len(), expected: expected.max(indexes.len()), accounts })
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

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

fn put_bytes(out: &mut Vec<u8>, field: u64, data: &[u8]) {
    put_varint(out, (field << 3) | 2);
    put_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn put_num(out: &mut Vec<u8>, field: u64, v: u64) {
    put_varint(out, field << 3);
    put_varint(out, v);
}

fn b64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |a, (i, b)| a | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.bytes() {
        match c {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(c as char),
            _ => out.push_str(&format!("%{c:02X}")),
        }
    }
    out
}

pub fn exportable(d: &Draft) -> Result<(), String> {
    if !matches!(d.digits, 6 | 8) {
        return Err(format!("{} digits can't be written in Google's format (6 or 8 only)", d.digits));
    }
    Ok(())
}

fn encode_entry(d: &Draft) -> Vec<u8> {
    let mut e = Vec::new();
    put_bytes(&mut e, 1, &d.secret);
    let name = if d.issuer.is_empty() {
        d.name.clone()
    } else {
        format!("{}:{}", d.issuer, d.name)
    };
    put_bytes(&mut e, 2, name.as_bytes());
    put_bytes(&mut e, 3, d.issuer.as_bytes());
    put_num(
        &mut e,
        4,
        match d.algo {
            Algo::Sha1 => 1,
            Algo::Sha256 => 2,
            Algo::Sha512 => 3,
        },
    );
    put_num(&mut e, 5, if d.digits == 8 { 2 } else { 1 });
    put_num(&mut e, 6, if d.kind == Kind::Hotp { 1 } else { 2 });
    if d.kind == Kind::Hotp {
        put_num(&mut e, 7, u64::from(d.counter));
    }
    e
}

pub fn encode_links(drafts: &[&Draft], per_code: usize, batch_id: u32) -> Vec<Zeroizing<String>> {
    let per_code = per_code.max(1);
    let batches: Vec<&[&Draft]> = drafts.chunks(per_code).collect();
    let total = batches.len();
    batches
        .into_iter()
        .enumerate()
        .map(|(i, group)| {
            let mut payload = Zeroizing::new(Vec::new());
            for d in group {
                let entry = Zeroizing::new(encode_entry(d));
                put_bytes(&mut payload, 1, &entry);
            }
            put_num(&mut payload, 2, 1);
            put_num(&mut payload, 3, total as u64);
            put_num(&mut payload, 4, i as u64);
            put_num(&mut payload, 5, u64::from(batch_id));
            let b64 = Zeroizing::new(b64_encode(&payload));
            Zeroizing::new(format!("{SCHEME}offline?data={}", percent_encode(&b64)))
        })
        .collect()
}

#[cfg(test)]
#[path = "migration_tests.rs"]
mod tests;
