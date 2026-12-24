// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use ciborium::value::Value;

use crate::cbor::{self, iv};
use crate::hid::{Control, Ctap, CtapErr};
use crate::pin::{Token, hmac256};

pub const CTAP_CREDENTIAL_MGMT: u8 = 0x0A;
const SUB_METADATA: i64 = 1;
const SUB_RPS_BEGIN: i64 = 2;
const SUB_RPS_NEXT: i64 = 3;
const SUB_CREDS_BEGIN: i64 = 4;
const SUB_CREDS_NEXT: i64 = 5;
const SUB_DELETE: i64 = 6;
const STATUS_NO_CREDENTIALS: u8 = 0x2E;
const MAX_RPS: u64 = 1024;
const MAX_CREDS_PER_RP: u64 = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Capacity {
    pub stored: u32,
    pub remaining: u32,
}

impl Capacity {
    pub fn total(&self) -> u32 {
        self.stored.saturating_add(self.remaining)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpEntry {
    pub id: String,
    pub name: Option<String>,
    pub id_hash: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Passkey {
    pub rp_id: String,
    pub rp_name: Option<String>,
    pub rp_hash: Vec<u8>,
    pub user_id: Vec<u8>,
    pub user_name: Option<String>,
    pub display_name: Option<String>,
    pub credential_id: Vec<u8>,
    pub cred_protect: Option<u8>,
    pub algorithm: Option<i64>,
}

impl Passkey {
    pub fn label(&self) -> String {
        match (&self.user_name, &self.display_name) {
            (Some(u), _) if !u.is_empty() => u.clone(),
            (_, Some(d)) if !d.is_empty() => d.clone(),
            _ => "(no user name)".to_string(),
        }
    }

    pub fn cred_protect_text(&self) -> Option<&'static str> {
        match self.cred_protect? {
            1 => Some("user verification optional"),
            2 => Some("verification optional with credential ID list"),
            3 => Some("user verification required"),
            _ => None,
        }
    }

    pub fn algorithm_text(&self) -> Option<&'static str> {
        match self.algorithm? {
            -7 => Some("ES256"),
            -8 => Some("EdDSA"),
            -257 => Some("RS256"),
            -35 => Some("ES384"),
            _ => None,
        }
    }
}

pub fn encode_params(params: &Value) -> Vec<u8> {
    cbor::encode(params)
}

pub fn auth_param(token: &Token, sub: i64, params: Option<&Value>) -> Vec<u8> {
    let mut msg = vec![sub as u8];
    if let Some(p) = params {
        msg.extend_from_slice(&encode_params(p));
    }
    hmac256(token.as_ref(), &msg).to_vec()
}

pub fn request(sub: i64, params: Option<Value>, token: Option<&Token>) -> Value {
    let mut m = vec![(iv(1), iv(sub))];
    if let Some(p) = &params {
        m.push((iv(2), p.clone()));
    }
    if let Some(t) = token {
        m.push((iv(3), iv(2)));
        m.push((iv(4), cbor::bytes(&auth_param(t, sub, params.as_ref()))));
    }
    Value::Map(m)
}

pub fn delete_params(credential_id: &[u8]) -> Value {
    Value::Map(vec![(
        iv(2),
        Value::Map(vec![
            (cbor::text("id"), cbor::bytes(credential_id)),
            (cbor::text("type"), cbor::text("public-key")),
        ]),
    )])
}

pub fn parse_capacity(v: &Value) -> Option<Capacity> {
    let stored = cbor::get(v, 1).and_then(cbor::as_u64)?;
    let remaining = cbor::get(v, 2).and_then(cbor::as_u64).unwrap_or(0);
    Some(Capacity {
        stored: stored.min(u32::MAX as u64) as u32,
        remaining: remaining.min(u32::MAX as u64) as u32,
    })
}

fn opt_text(v: &Value, key: &str) -> Option<String> {
    cbor::get_text(v, key)
        .and_then(cbor::as_text)
        .map(str::to_string)
}

pub fn parse_rp(v: &Value) -> Option<RpEntry> {
    let rp = cbor::get(v, 3)?;
    let id = opt_text(rp, "id")?;
    let hash = cbor::get(v, 4).and_then(cbor::as_bytes)?.to_vec();
    Some(RpEntry {
        id,
        name: opt_text(rp, "name"),
        id_hash: hash,
    })
}

pub fn parse_credential(v: &Value, rp: &RpEntry) -> Option<Passkey> {
    let user = cbor::get(v, 6)?;
    let cred = cbor::get(v, 7)?;
    let credential_id = cbor::get_text(cred, "id")
        .and_then(cbor::as_bytes)?
        .to_vec();
    let user_id = cbor::get_text(user, "id")
        .and_then(cbor::as_bytes)
        .map(<[u8]>::to_vec)
        .unwrap_or_default();
    Some(Passkey {
        rp_id: rp.id.clone(),
        rp_name: rp.name.clone(),
        rp_hash: rp.id_hash.clone(),
        user_id,
        user_name: opt_text(user, "name"),
        display_name: opt_text(user, "displayName"),
        credential_id,
        cred_protect: cbor::get(v, 10)
            .and_then(cbor::as_u64)
            .and_then(|n| u8::try_from(n).ok()),
        algorithm: cbor::get(v, 8)
            .and_then(|k| cbor::get(k, 3))
            .and_then(cbor::as_i64),
    })
}

#[derive(Debug, Clone, Default)]
pub struct PasskeyList {
    pub capacity: Capacity,
    pub passkeys: Vec<Passkey>,
}

fn call(
    ctap: &mut Ctap,
    ctl: &mut Control<'_>,
    req: &Value,
) -> Result<Option<Value>, CtapErr> {
    ctap.call(CTAP_CREDENTIAL_MGMT, Some(req), ctl)
}

pub fn list_all(
    ctap: &mut Ctap,
    ctl: &mut Control<'_>,
    token: &Token,
) -> Result<PasskeyList, CtapErr> {
    let meta = call(ctap, ctl, &request(SUB_METADATA, None, Some(token)))?
        .ok_or_else(|| CtapErr::Protocol("empty metadata reply".into()))?;
    let capacity = parse_capacity(&meta)
        .ok_or_else(|| CtapErr::Protocol("metadata reply has no credential count".into()))?;
    let mut out = PasskeyList {
        capacity,
        passkeys: Vec::new(),
    };
    if capacity.stored == 0 {
        return Ok(out);
    }
    let first = match call(ctap, ctl, &request(SUB_RPS_BEGIN, None, Some(token))) {
        Ok(Some(v)) => v,
        Ok(None) => return Ok(out),
        Err(CtapErr::Status(STATUS_NO_CREDENTIALS)) => return Ok(out),
        Err(e) => return Err(e),
    };
    let total = cbor::get(&first, 5)
        .and_then(cbor::as_u64)
        .unwrap_or(1)
        .clamp(1, MAX_RPS);
    let mut rps = vec![
        parse_rp(&first)
            .ok_or_else(|| CtapErr::Protocol("unreadable relying-party entry".into()))?,
    ];
    for _ in 1..total {
        let v = call(ctap, ctl, &request(SUB_RPS_NEXT, None, None))?
            .ok_or_else(|| CtapErr::Protocol("empty relying-party reply".into()))?;
        rps.push(
            parse_rp(&v)
                .ok_or_else(|| CtapErr::Protocol("unreadable relying-party entry".into()))?,
        );
    }
    for rp in &rps {
        let params = Value::Map(vec![(iv(1), cbor::bytes(&rp.id_hash))]);
        let first = match call(
            ctap,
            ctl,
            &request(SUB_CREDS_BEGIN, Some(params), Some(token)),
        ) {
            Ok(Some(v)) => v,
            Ok(None) => continue,
            Err(CtapErr::Status(STATUS_NO_CREDENTIALS)) => continue,
            Err(e) => return Err(e),
        };
        let n = cbor::get(&first, 9)
            .and_then(cbor::as_u64)
            .unwrap_or(1)
            .clamp(1, MAX_CREDS_PER_RP);
        if let Some(p) = parse_credential(&first, rp) {
            out.passkeys.push(p);
        }
        for _ in 1..n {
            let v = call(ctap, ctl, &request(SUB_CREDS_NEXT, None, None))?
                .ok_or_else(|| CtapErr::Protocol("empty credential reply".into()))?;
            if let Some(p) = parse_credential(&v, rp) {
                out.passkeys.push(p);
            }
        }
    }
    Ok(out)
}

pub fn delete(
    ctap: &mut Ctap,
    ctl: &mut Control<'_>,
    token: &Token,
    credential_id: &[u8],
) -> Result<(), CtapErr> {
    call(
        ctap,
        ctl,
        &request(SUB_DELETE, Some(delete_params(credential_id)), Some(token)),
    )?;
    Ok(())
}

#[cfg(test)]
#[path = "credman_tests.rs"]
mod tests;
