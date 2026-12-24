// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use ciborium::value::{Integer, Value};

pub fn iv(n: i64) -> Value {
    Value::Integer(Integer::from(n))
}

pub fn bytes(b: &[u8]) -> Value {
    Value::Bytes(b.to_vec())
}

pub fn text(s: &str) -> Value {
    Value::Text(s.to_string())
}

pub fn encode(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    if ciborium::ser::into_writer(v, &mut out).is_err() {
        out.clear();
    }
    out
}

pub fn decode(b: &[u8]) -> Option<Value> {
    ciborium::de::from_reader(b).ok()
}

pub fn get(v: &Value, key: i64) -> Option<&Value> {
    let Value::Map(m) = v else { return None };
    m.iter().find_map(|(k, val)| match k {
        Value::Integer(i) if i128::from(*i) == i128::from(key) => Some(val),
        _ => None,
    })
}

pub fn get_text<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    let Value::Map(m) = v else { return None };
    m.iter().find_map(|(k, val)| match k {
        Value::Text(t) if t == key => Some(val),
        _ => None,
    })
}

pub fn as_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Integer(i) => u64::try_from(i128::from(*i)).ok(),
        _ => None,
    }
}

pub fn as_i64(v: &Value) -> Option<i64> {
    match v {
        Value::Integer(i) => i64::try_from(i128::from(*i)).ok(),
        _ => None,
    }
}

pub fn as_bytes(v: &Value) -> Option<&[u8]> {
    match v {
        Value::Bytes(b) => Some(b),
        _ => None,
    }
}

pub fn as_text(v: &Value) -> Option<&str> {
    match v {
        Value::Text(t) => Some(t),
        _ => None,
    }
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn short_hex(b: &[u8], keep: usize) -> String {
    let full = hex(b);
    if full.len() <= keep * 2 {
        full
    } else {
        format!("{}…{}", &full[..keep], &full[full.len() - keep..])
    }
}
