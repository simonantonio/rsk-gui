// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use std::ffi::CStr;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use pcsc::{Context, Protocols, Scope, ShareMode};

pub const SW_OK: u16 = 0x9000;
const MAX_CHAIN: usize = 64;
const MAX_TOTAL: usize = 64 * 1024;

pub trait Card {
    fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>, String>;
}

pub struct Reply {
    pub data: Vec<u8>,
    pub sw: u16,
}

impl Reply {
    pub fn ok(&self) -> bool {
        self.sw == SW_OK
    }
}

pub fn exchange(card: &mut dyn Card, apdu: &[u8]) -> Result<Reply, String> {
    let r = card.transmit(apdu)?;
    if r.len() < 2 {
        return Err("the card answered with fewer than two bytes".into());
    }
    let (data, sw) = r.split_at(r.len() - 2);
    Ok(Reply {
        data: data.to_vec(),
        sw: u16::from_be_bytes([sw[0], sw[1]]),
    })
}

pub fn exchange_chained(
    card: &mut dyn Card,
    apdu: &[u8],
    more: &[u8],
) -> Result<Reply, String> {
    let mut reply = exchange(card, apdu)?;
    let mut rounds = 0;
    while reply.sw >> 8 == 0x61 {
        rounds += 1;
        if rounds > MAX_CHAIN {
            return Err("the card kept chaining its answer".into());
        }
        let next = exchange(card, more)?;
        reply.data.extend_from_slice(&next.data);
        if reply.data.len() > MAX_TOTAL {
            return Err("the card's answer is too large".into());
        }
        reply.sw = next.sw;
    }
    Ok(reply)
}

pub fn apdu(cla: u8, ins: u8, p1: u8, p2: u8, data: &[u8]) -> Vec<u8> {
    let mut a = vec![cla, ins, p1, p2];
    if !data.is_empty() {
        a.push(data.len() as u8);
        a.extend_from_slice(data);
    }
    a.push(0x00);
    a
}

pub fn select_apdu(aid: &[u8]) -> Vec<u8> {
    apdu(0x00, 0xA4, 0x04, 0x00, aid)
}

pub struct PcscCard {
    card: pcsc::Card,
}

impl Card for PcscCard {
    fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>, String> {
        let mut buf = vec![0u8; 8192];
        self.card
            .transmit(apdu, &mut buf)
            .map(|r| r.to_vec())
            .map_err(|e| format!("smart-card transmit failed: {e}"))
    }
}

const READER_TOKEN_DEFAULT: &str = "RS-Key";
const READER_TOKEN_INTEROP: &str = "RSK";
const READER_TOKEN_SERIAL: &str = "(rs-key-0001)";

pub fn pick_reader<'a>(readers: &[&'a CStr]) -> Result<&'a CStr, String> {
    let matching: Vec<&CStr> = readers
        .iter()
        .filter(|r| {
            let n = r.to_string_lossy();
            n.contains(READER_TOKEN_DEFAULT)
                || n.contains(READER_TOKEN_INTEROP)
                || n.contains(READER_TOKEN_SERIAL)
        })
        .copied()
        .collect();
    match matching.as_slice() {
        [one] => Ok(one),
        [] if readers.is_empty() => Err("no smart-card readers (is pcscd running?)".into()),
        [] => Err("no RS-Key smart-card reader found".into()),
        many => Err(format!(
            "{} RS-Key readers found - unplug all but one",
            many.len()
        )),
    }
}

pub fn open_pcsc() -> Result<PcscCard, String> {
    let ctx = Context::establish(Scope::User)
        .map_err(|e| format!("cannot reach the PC/SC service: {e}"))?;
    let mut names = [0u8; 2048];
    let readers: Vec<&CStr> = ctx
        .list_readers(&mut names)
        .map_err(|e| format!("cannot list smart-card readers: {e}"))?
        .collect();
    let target = pick_reader(&readers)?;
    let card = ctx
        .connect(target, ShareMode::Shared, Protocols::ANY)
        .map_err(|e| format!("the smart-card reader is busy or not answering ({e})"))?;
    Ok(PcscCard { card })
}

const OP_CCID: u8 = 0x00;
const CCID_POWER_ON: u8 = 0x62;
const CCID_XFR_BLOCK: u8 = 0x6F;
const CCID_DATA_BLOCK_RET: u8 = 0x80;
const CCID_HEADER: usize = 10;
const STATUS_MASK: u8 = 0xC0;
const STATUS_TIMEEXT: u8 = 0x80;
const STATUS_FAILED: u8 = 0x40;

pub struct TcpCard {
    stream: TcpStream,
    seq: u8,
}

impl TcpCard {
    pub fn connect(addr: &str) -> Result<Self, String> {
        let sock = addr
            .parse()
            .map_err(|e| format!("bad address {addr}: {e}"))?;
        let stream = TcpStream::connect_timeout(&sock, Duration::from_secs(2))
            .map_err(|e| format!("connect {addr}: {e}"))?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(120)));
        let mut c = TcpCard { stream, seq: 0 };
        c.exchange_msg(CCID_POWER_ON, &[])?;
        Ok(c)
    }

    fn read_exact(&mut self, n: usize) -> Result<Vec<u8>, String> {
        let mut buf = vec![0u8; n];
        self.stream
            .read_exact(&mut buf)
            .map_err(|e| format!("emulator card socket: {e}"))?;
        Ok(buf)
    }

    fn exchange_msg(&mut self, msg_type: u8, payload: &[u8]) -> Result<Vec<u8>, String> {
        self.seq = self.seq.wrapping_add(1);
        let mut header = vec![msg_type];
        header.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        header.extend_from_slice(&[0, self.seq, 0, 0, 0]);
        let mut out = vec![OP_CCID];
        out.extend_from_slice(&((CCID_HEADER + payload.len()) as u32).to_be_bytes());
        out.extend_from_slice(&header);
        out.extend_from_slice(payload);
        self.stream
            .write_all(&out)
            .map_err(|e| format!("emulator card socket: {e}"))?;
        loop {
            let len = self.read_exact(4)?;
            let n = u32::from_be_bytes([len[0], len[1], len[2], len[3]]) as usize;
            if !(CCID_HEADER..=70_000).contains(&n) {
                return Err("bad frame length from the emulator".into());
            }
            let resp = self.read_exact(n)?;
            if resp[6] != self.seq {
                return Err("CCID sequence mismatch".into());
            }
            if resp[0] == CCID_DATA_BLOCK_RET && resp[7] & STATUS_MASK == STATUS_TIMEEXT {
                continue;
            }
            if msg_type == CCID_XFR_BLOCK && resp[7] & STATUS_MASK == STATUS_FAILED {
                return Err(format!("the reader refused the block (bError {:02X})", resp[8]));
            }
            let dw = u32::from_le_bytes([resp[1], resp[2], resp[3], resp[4]]) as usize;
            if resp.len() < CCID_HEADER + dw {
                return Err("short CCID reply".into());
            }
            return Ok(resp[CCID_HEADER..CCID_HEADER + dw].to_vec());
        }
    }
}

impl Card for TcpCard {
    fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>, String> {
        self.exchange_msg(CCID_XFR_BLOCK, apdu)
    }
}

#[cfg(test)]
pub struct ScriptCard {
    pub replies: std::collections::VecDeque<Vec<u8>>,
    pub sent: Vec<Vec<u8>>,
}

#[cfg(test)]
impl ScriptCard {
    pub fn new(replies: Vec<Vec<u8>>) -> Self {
        ScriptCard {
            replies: replies.into(),
            sent: Vec::new(),
        }
    }
}

#[cfg(test)]
impl Card for ScriptCard {
    fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>, String> {
        self.sent.push(apdu.to_vec());
        self.replies
            .pop_front()
            .ok_or_else(|| "script exhausted".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn apdu_encoding_adds_lc_and_le() {
        assert_eq!(apdu(0, 0xA1, 0, 0, &[]), vec![0, 0xA1, 0, 0, 0]);
        assert_eq!(apdu(0, 2, 0, 0, &[1, 2]), vec![0, 2, 0, 0, 2, 1, 2, 0]);
        assert_eq!(
            select_apdu(&[0xA0, 0x01]),
            vec![0, 0xA4, 4, 0, 2, 0xA0, 1, 0]
        );
    }

    #[test]
    fn chaining_follows_61xx_and_concatenates() {
        let mut card = ScriptCard::new(vec![
            vec![1, 2, 0x61, 0x02],
            vec![3, 4, 0x61, 0x01],
            vec![5, 0x90, 0x00],
        ]);
        let r = exchange_chained(&mut card, &[0, 0xA1, 0, 0, 0], &[0, 0xA5, 0, 0]).unwrap();
        assert_eq!(r.data, vec![1, 2, 3, 4, 5]);
        assert!(r.ok());
        assert_eq!(card.sent[1], vec![0, 0xA5, 0, 0]);
        assert_eq!(card.sent.len(), 3);
    }

    #[test]
    fn endless_chaining_is_refused() {
        let mut card = ScriptCard::new(vec![vec![0x61, 0x00]; 200]);
        assert!(exchange_chained(&mut card, &[0, 0xA1, 0, 0, 0], &[0, 0xA5, 0, 0]).is_err());
    }

    #[test]
    fn short_reply_is_an_error() {
        let mut card = ScriptCard::new(vec![vec![0x90]]);
        assert!(exchange(&mut card, &[0, 0, 0, 0]).is_err());
    }

    #[test]
    fn reader_selection_is_exclusive() {
        let a = CString::new("Yubico YubiKey OTP+FIDO+CCID (rs-key-0001) 00 00").unwrap();
        let b = CString::new("Some Other Reader 00 00").unwrap();
        assert!(pick_reader(&[b.as_c_str(), a.as_c_str()]).is_ok());
        assert!(pick_reader(&[b.as_c_str()]).is_err());
        assert!(pick_reader(&[a.as_c_str(), a.as_c_str()]).is_err());
        assert!(pick_reader(&[]).is_err());
    }
}
