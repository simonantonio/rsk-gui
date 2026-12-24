// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ciborium::value::Value;
use rand_core::{OsRng, RngCore};

use crate::cbor;

pub const REPORT_LEN: usize = 64;
const BROADCAST: [u8; 4] = [0xff; 4];
const CMD_INIT: u8 = 0x86;
const CMD_CBOR: u8 = 0x90;
const CMD_CANCEL: u8 = 0x91;
const CMD_KEEPALIVE: u8 = 0xBB;
const CMD_ERROR: u8 = 0xBF;
const INIT_DATA: usize = 57;
const CONT_DATA: usize = 59;
const SLICE_MS: i32 = 100;
const CANCEL_GRACE: Duration = Duration::from_secs(3);
pub const FIDO_USAGE_PAGE: u16 = 0xF1D0;

pub const KEEPALIVE_UP_NEEDED: u8 = 0x02;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CtapErr {
    Transport(String),
    Timeout,
    Protocol(String),
    Status(u8),
}

impl CtapErr {
    pub fn status(&self) -> Option<u8> {
        match self {
            CtapErr::Status(s) => Some(*s),
            _ => None,
        }
    }
}

impl std::fmt::Display for CtapErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CtapErr::Transport(e) => write!(f, "USB transport error: {e}"),
            CtapErr::Timeout => write!(f, "the key did not answer in time"),
            CtapErr::Protocol(e) => write!(f, "unexpected reply from the key: {e}"),
            CtapErr::Status(s) => write!(f, "{}", status_text(*s)),
        }
    }
}

pub fn status_text(s: u8) -> String {
    let t = match s {
        0x01 => "the key rejected the command (invalid command)",
        0x02 => "the key rejected a parameter",
        0x03 => "bad length in the request",
        0x11 => "the request was too large for the key",
        0x12 => "the key could not parse the request",
        0x14 => "a required field was missing",
        0x25 => "no matching credential on the key",
        0x27 => "denied: the button was not pressed in time, or the request was refused",
        0x2B => "the key does not support that request",
        0x2D => "cancelled",
        0x2E => "nothing stored",
        0x2F => "the on-key prompt timed out",
        0x30 => "not allowed in the key's current state",
        0x31 => "wrong PIN",
        0x32 => "the PIN is blocked: all attempts are used up",
        0x33 => "the PIN session was rejected - unlock again",
        0x34 => "too many wrong PIN tries since plug-in: unplug and replug the key",
        0x35 => "no PIN is set on this key",
        0x36 => "a PIN is required",
        0x37 => "the key is busy",
        0x3A => "the action timed out",
        0x3B => "touch required",
        _ => return format!("the key returned CTAP status 0x{s:02x}"),
    };
    t.to_string()
}

pub trait Link {
    fn write(&mut self, report: &[u8]) -> Result<(), String>;
    fn read(&mut self, ms: i32) -> Result<Option<Vec<u8>>, String>;
}

pub struct HidLink(pub hidapi::HidDevice);

impl Link for HidLink {
    fn write(&mut self, report: &[u8]) -> Result<(), String> {
        let mut buf = [0u8; REPORT_LEN + 1];
        let n = report.len().min(REPORT_LEN);
        buf[1..1 + n].copy_from_slice(&report[..n]);
        self.0.write(&buf).map(|_| ()).map_err(|e| e.to_string())
    }

    fn read(&mut self, ms: i32) -> Result<Option<Vec<u8>>, String> {
        let mut buf = [0u8; REPORT_LEN];
        match self.0.read_timeout(&mut buf, ms) {
            Ok(0) => Ok(None),
            Ok(n) => Ok(Some(buf[..n].to_vec())),
            Err(e) => Err(e.to_string()),
        }
    }
}

pub struct TcpLink {
    stream: TcpStream,
    pending: Vec<u8>,
}

impl TcpLink {
    pub fn connect(addr: &str) -> Result<Self, String> {
        let sock = addr
            .parse()
            .map_err(|e| format!("bad address {addr}: {e}"))?;
        let stream = TcpStream::connect_timeout(&sock, Duration::from_secs(2))
            .map_err(|e| format!("connect {addr}: {e}"))?;
        let _ = stream.set_nodelay(true);
        Ok(TcpLink {
            stream,
            pending: Vec::new(),
        })
    }
}

impl Link for TcpLink {
    fn write(&mut self, report: &[u8]) -> Result<(), String> {
        let mut buf = [0u8; REPORT_LEN];
        let n = report.len().min(REPORT_LEN);
        buf[..n].copy_from_slice(&report[..n]);
        self.stream.write_all(&buf).map_err(|e| e.to_string())
    }

    fn read(&mut self, ms: i32) -> Result<Option<Vec<u8>>, String> {
        let deadline = Instant::now() + Duration::from_millis(ms.max(1) as u64);
        while self.pending.len() < REPORT_LEN {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(None);
            }
            self.stream
                .set_read_timeout(Some(left.max(Duration::from_millis(1))))
                .map_err(|e| e.to_string())?;
            let mut chunk = [0u8; REPORT_LEN];
            match self.stream.read(&mut chunk) {
                Ok(0) => return Err("the emulator closed the connection".into()),
                Ok(n) => self.pending.extend_from_slice(&chunk[..n]),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return Ok(None);
                }
                Err(e) => return Err(e.to_string()),
            }
        }
        Ok(Some(self.pending.drain(..REPORT_LEN).collect()))
    }
}

pub struct Control<'a> {
    pub cancel: &'a AtomicBool,
    pub limit: Duration,
    pub on_keepalive: &'a mut dyn FnMut(u8),
}

pub struct Ctap {
    link: Box<dyn Link>,
    cid: [u8; 4],
}

fn init_frame(cid: [u8; 4], cmd: u8, len: usize, data: &[u8]) -> Vec<u8> {
    let mut f = cid.to_vec();
    f.push(cmd);
    f.push((len >> 8) as u8);
    f.push((len & 0xff) as u8);
    f.extend_from_slice(data);
    f
}

pub fn frames(cid: [u8; 4], cmd: u8, payload: &[u8]) -> Vec<Vec<u8>> {
    let first = payload.len().min(INIT_DATA);
    let mut out = vec![init_frame(cid, cmd, payload.len(), &payload[..first])];
    let mut off = first;
    let mut seq = 0u8;
    while off < payload.len() {
        let end = (off + CONT_DATA).min(payload.len());
        let mut f = cid.to_vec();
        f.push(seq);
        f.extend_from_slice(&payload[off..end]);
        out.push(f);
        off = end;
        seq = seq.wrapping_add(1);
    }
    out
}

impl Ctap {
    pub fn open(mut link: Box<dyn Link>) -> Result<Self, CtapErr> {
        let mut nonce = [0u8; 8];
        OsRng.fill_bytes(&mut nonce);
        link.write(&init_frame(BROADCAST, CMD_INIT, 8, &nonce))
            .map_err(CtapErr::Transport)?;
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            let Some(r) = link.read(300).map_err(CtapErr::Transport)? else {
                continue;
            };
            if r.len() >= 24 && r[4] == CMD_INIT && r[7..15] == nonce {
                return Ok(Ctap {
                    link,
                    cid: [r[15], r[16], r[17], r[18]],
                });
            }
        }
        Err(CtapErr::Protocol("no answer to CTAPHID INIT".into()))
    }

    pub fn transact(
        &mut self,
        cmd: u8,
        payload: &[u8],
        ctl: &mut Control<'_>,
    ) -> Result<Vec<u8>, CtapErr> {
        for f in frames(self.cid, cmd, payload) {
            self.link.write(&f).map_err(CtapErr::Transport)?;
        }
        let mut deadline = Instant::now() + ctl.limit;
        let mut cancel_sent = false;
        let mut first: Option<(usize, Vec<u8>)> = None;
        let mut next_seq = 0u8;
        loop {
            if ctl.cancel.load(Ordering::SeqCst) && !cancel_sent {
                cancel_sent = true;
                let f = init_frame(self.cid, CMD_CANCEL, 0, &[]);
                self.link.write(&f).map_err(CtapErr::Transport)?;
                deadline = deadline.min(Instant::now() + CANCEL_GRACE);
            }
            if Instant::now() > deadline {
                return Err(CtapErr::Timeout);
            }
            let Some(f) = self.link.read(SLICE_MS).map_err(CtapErr::Transport)? else {
                continue;
            };
            if f.len() < 5 || f[..4] != self.cid {
                continue;
            }
            match &mut first {
                None => {
                    if f[4] & 0x80 == 0 {
                        continue;
                    }
                    if f[4] == CMD_KEEPALIVE {
                        (ctl.on_keepalive)(f.get(7).copied().unwrap_or(0));
                        continue;
                    }
                    if f.len() < 7 {
                        return Err(CtapErr::Protocol("short frame".into()));
                    }
                    if f[4] == CMD_ERROR {
                        return Err(CtapErr::Protocol(format!(
                            "CTAPHID error 0x{:02x}",
                            f[7]
                        )));
                    }
                    if f[4] != cmd {
                        return Err(CtapErr::Protocol(format!(
                            "answered command 0x{:02x} with 0x{:02x}",
                            cmd, f[4]
                        )));
                    }
                    let len = ((f[5] as usize) << 8) | f[6] as usize;
                    let take = len.min(f.len() - 7).min(INIT_DATA);
                    let data = f[7..7 + take].to_vec();
                    if data.len() >= len {
                        return Ok(data);
                    }
                    first = Some((len, data));
                }
                Some((len, data)) => {
                    if f[4] & 0x80 != 0 {
                        if f[4] == CMD_KEEPALIVE {
                            (ctl.on_keepalive)(f.get(7).copied().unwrap_or(0));
                        }
                        continue;
                    }
                    if f[4] != next_seq {
                        return Err(CtapErr::Protocol("continuation out of sequence".into()));
                    }
                    next_seq = next_seq.wrapping_add(1);
                    let take = (*len - data.len()).min(f.len() - 5).min(CONT_DATA);
                    data.extend_from_slice(&f[5..5 + take]);
                    if data.len() >= *len {
                        return Ok(std::mem::take(data));
                    }
                }
            }
        }
    }

    pub fn call(
        &mut self,
        ctap_cmd: u8,
        params: Option<&Value>,
        ctl: &mut Control<'_>,
    ) -> Result<Option<Value>, CtapErr> {
        let mut payload = vec![ctap_cmd];
        if let Some(p) = params {
            payload.extend_from_slice(&cbor::encode(p));
        }
        let r = self.transact(CMD_CBOR, &payload, ctl)?;
        let Some((&status, body)) = r.split_first() else {
            return Err(CtapErr::Protocol("empty reply".into()));
        };
        if status != 0 {
            return Err(CtapErr::Status(status));
        }
        if body.is_empty() {
            return Ok(None);
        }
        cbor::decode(body)
            .map(Some)
            .ok_or_else(|| CtapErr::Protocol("reply is not valid CBOR".into()))
    }
}

pub fn simple_control<'a>(
    cancel: &'a AtomicBool,
    secs: u64,
    on_keepalive: &'a mut dyn FnMut(u8),
) -> Control<'a> {
    Control {
        cancel,
        limit: Duration::from_secs(secs),
        on_keepalive,
    }
}

#[cfg(test)]
#[path = "hid_tests.rs"]
mod tests;
