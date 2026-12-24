// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use zeroize::Zeroizing;

use crate::oath::{Algo, Kind};

pub struct Draft {
    pub kind: Kind,
    pub issuer: String,
    pub name: String,
    pub secret: Zeroizing<Vec<u8>>,
    pub algo: Algo,
    pub digits: u8,
    pub period: u32,
    pub counter: u32,
    pub touch: bool,
}

impl std::fmt::Debug for Draft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Draft")
            .field("kind", &self.kind)
            .field("issuer", &self.issuer)
            .field("name", &self.name)
            .field("secret", &"<hidden>")
            .finish()
    }
}

impl Draft {
    pub fn blank() -> Self {
        Draft {
            kind: Kind::Totp,
            issuer: String::new(),
            name: String::new(),
            secret: Zeroizing::new(Vec::new()),
            algo: Algo::Sha1,
            digits: 6,
            period: 30,
            counter: 0,
            touch: false,
        }
    }
}

pub fn decode_base32(input: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut out = Zeroizing::new(Vec::new());
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    let mut seen = 0usize;
    for c in input.chars() {
        if c == ' ' || c == '-' || c == '\n' || c == '\t' {
            continue;
        }
        if c == '=' {
            continue;
        }
        let v = match c.to_ascii_uppercase() {
            ch @ 'A'..='Z' => ch as u32 - 'A' as u32,
            ch @ '2'..='7' => ch as u32 - '2' as u32 + 26,
            _ => return Err(format!("'{c}' is not a base32 character (A-Z and 2-7 only)")),
        };
        seen += 1;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    if seen == 0 {
        return Err("the secret is empty".into());
    }
    if out.is_empty() {
        return Err("the secret is too short".into());
    }
    Ok(out)
}

pub fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                let hex = std::str::from_utf8(&b[i + 1..i + 3]).ok();
                match hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                    Some(v) => {
                        out.push(v);
                        i += 3;
                    }
                    None => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn parse_uri(uri: &str) -> Result<Draft, String> {
    let uri = uri.trim();
    let rest = uri
        .strip_prefix("otpauth://")
        .or_else(|| uri.strip_prefix("OTPAUTH://"))
        .ok_or("not an otpauth:// link")?;
    let (kind_str, rest) = rest.split_once('/').ok_or("the link has no account label")?;
    let kind = match kind_str.to_ascii_lowercase().as_str() {
        "totp" => Kind::Totp,
        "hotp" => Kind::Hotp,
        other => return Err(format!("unsupported account type '{other}' (totp and hotp only)")),
    };
    let (label_raw, query) = rest.split_once('?').unwrap_or((rest, ""));
    let label = percent_decode(label_raw);
    let (label_issuer, name) = match label.split_once(':') {
        Some((i, n)) => (i.trim().to_string(), n.trim().to_string()),
        None => (String::new(), label.trim().to_string()),
    };
    let mut d = Draft::blank();
    d.kind = kind;
    d.issuer = label_issuer;
    d.name = name;
    let mut have_secret = false;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let v = percent_decode(v);
        match k.to_ascii_lowercase().as_str() {
            "secret" => {
                d.secret = decode_base32(&v)?;
                have_secret = true;
            }
            "issuer" => {
                if !v.trim().is_empty() {
                    d.issuer = v.trim().to_string();
                }
            }
            "algorithm" => {
                d.algo = Algo::parse(&v).ok_or_else(|| {
                    format!("unsupported algorithm '{v}' (SHA1, SHA256 or SHA512)")
                })?;
            }
            "digits" => {
                d.digits = v
                    .parse()
                    .ok()
                    .filter(|n| (6..=8).contains(n))
                    .ok_or_else(|| format!("unsupported digit count '{v}' (6, 7 or 8)"))?;
            }
            "period" => {
                d.period = v
                    .parse()
                    .ok()
                    .filter(|n| *n >= 1)
                    .ok_or_else(|| format!("bad period '{v}'"))?;
            }
            "counter" => {
                d.counter = v.parse().map_err(|_| format!("bad counter '{v}'"))?;
            }
            _ => {}
        }
    }
    if !have_secret {
        return Err("the link has no secret= parameter".into());
    }
    Ok(d)
}

#[cfg(test)]
#[path = "otpauth_tests.rs"]
mod tests;
