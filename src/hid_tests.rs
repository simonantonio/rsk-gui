// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Simon Antonio

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use super::*;
use crate::cbor::iv;

#[derive(Default)]
pub struct Script {
    pub incoming: VecDeque<Vec<u8>>,
    pub written: Vec<Vec<u8>>,
}

pub struct ScriptLink(pub Rc<RefCell<Script>>);

impl Link for ScriptLink {
    fn write(&mut self, report: &[u8]) -> Result<(), String> {
        self.0.borrow_mut().written.push(report.to_vec());
        Ok(())
    }

    fn read(&mut self, _ms: i32) -> Result<Option<Vec<u8>>, String> {
        let next = self.0.borrow_mut().incoming.pop_front();
        if next.is_none() {
            std::thread::sleep(Duration::from_millis(5));
        }
        Ok(next)
    }
}

const CID: [u8; 4] = [1, 2, 3, 4];

fn ctap_with(script: &Rc<RefCell<Script>>) -> Ctap {
    Ctap {
        link: Box::new(ScriptLink(script.clone())),
        cid: CID,
    }
}

fn pad(mut f: Vec<u8>) -> Vec<u8> {
    f.resize(REPORT_LEN, 0);
    f
}

fn ctl<'a>(cancel: &'a AtomicBool, ka: &'a mut dyn FnMut(u8)) -> Control<'a> {
    Control {
        cancel,
        limit: Duration::from_millis(400),
        on_keepalive: ka,
    }
}

#[test]
fn framing_splits_into_init_and_continuations() {
    let payload: Vec<u8> = (0..130u32).map(|i| i as u8).collect();
    let f = frames(CID, CMD_CBOR, &payload);
    assert_eq!(f.len(), 3);
    assert_eq!(&f[0][..7], &[1, 2, 3, 4, 0x90, 0, 130]);
    assert_eq!(f[0].len(), 7 + 57);
    assert_eq!(&f[1][..5], &[1, 2, 3, 4, 0]);
    assert_eq!(f[1].len(), 5 + 59);
    assert_eq!(&f[2][..5], &[1, 2, 3, 4, 1]);
    assert_eq!(f[2].len(), 5 + 130 - 57 - 59);
    let mut joined = f[0][7..].to_vec();
    joined.extend_from_slice(&f[1][5..]);
    joined.extend_from_slice(&f[2][5..]);
    assert_eq!(joined, payload);
}

#[test]
fn reassembles_multi_packet_reply_and_ignores_other_channels() {
    let body: Vec<u8> = (0..100u32).map(|i| (i * 3) as u8).collect();
    let mut reply = vec![0u8];
    reply.extend_from_slice(&body);
    let script = Rc::new(RefCell::new(Script::default()));
    {
        let mut s = script.borrow_mut();
        let mut other = vec![9, 9, 9, 9, 0x90, 0, 1, 0];
        other.resize(64, 0);
        s.incoming.push_back(other);
        let mut first = CID.to_vec();
        first.extend_from_slice(&[0x90, 0, reply.len() as u8]);
        first.extend_from_slice(&reply[..57]);
        s.incoming.push_back(pad(first));
        let mut cont = CID.to_vec();
        cont.push(0);
        cont.extend_from_slice(&reply[57..]);
        s.incoming.push_back(pad(cont));
    }
    let mut ctap = ctap_with(&script);
    let cancel = AtomicBool::new(false);
    let mut ka = |_| {};
    let out = ctap
        .transact(CMD_CBOR, &[0x04], &mut ctl(&cancel, &mut ka))
        .unwrap();
    assert_eq!(out, reply);
}

#[test]
fn keepalive_up_needed_reaches_the_callback() {
    let script = Rc::new(RefCell::new(Script::default()));
    {
        let mut s = script.borrow_mut();
        let mut ka = CID.to_vec();
        ka.extend_from_slice(&[0xBB, 0, 1, KEEPALIVE_UP_NEEDED]);
        s.incoming.push_back(pad(ka));
        let mut done = CID.to_vec();
        done.extend_from_slice(&[0x90, 0, 1, 0]);
        s.incoming.push_back(pad(done));
    }
    let mut ctap = ctap_with(&script);
    let cancel = AtomicBool::new(false);
    let mut seen = Vec::new();
    {
        let mut cb = |s| seen.push(s);
        let out = ctap
            .transact(CMD_CBOR, &[0x04], &mut ctl(&cancel, &mut cb))
            .unwrap();
        assert_eq!(out, vec![0]);
    }
    assert_eq!(seen, vec![KEEPALIVE_UP_NEEDED]);
}

#[test]
fn cancel_flag_sends_cancel_frame_and_returns_cancelled_status() {
    let script = Rc::new(RefCell::new(Script::default()));
    let mut ctap = ctap_with(&script);
    let cancel = AtomicBool::new(true);
    let mut done = CID.to_vec();
    done.extend_from_slice(&[0x90, 0, 1, 0x2D]);
    script.borrow_mut().incoming.push_back(pad(done));
    let mut ka = |_| {};
    let r = ctap
        .call(0x04, None, &mut ctl(&cancel, &mut ka))
        .unwrap_err();
    assert_eq!(r, CtapErr::Status(0x2D));
    let written = script.borrow().written.clone();
    assert!(written.iter().any(|f| f[..5] == [1, 2, 3, 4, 0x91]));
}

#[test]
fn silent_device_times_out() {
    let script = Rc::new(RefCell::new(Script::default()));
    let mut ctap = ctap_with(&script);
    let cancel = AtomicBool::new(false);
    let mut ka = |_| {};
    let r = ctap
        .transact(CMD_CBOR, &[0x04], &mut ctl(&cancel, &mut ka))
        .unwrap_err();
    assert_eq!(r, CtapErr::Timeout);
}

#[test]
fn ctaphid_error_frame_is_a_protocol_error() {
    let script = Rc::new(RefCell::new(Script::default()));
    let mut e = CID.to_vec();
    e.extend_from_slice(&[0xBF, 0, 1, 0x06]);
    script.borrow_mut().incoming.push_back(pad(e));
    let mut ctap = ctap_with(&script);
    let cancel = AtomicBool::new(false);
    let mut ka = |_| {};
    let r = ctap
        .transact(CMD_CBOR, &[0x04], &mut ctl(&cancel, &mut ka))
        .unwrap_err();
    assert!(matches!(r, CtapErr::Protocol(_)));
}

#[test]
fn call_decodes_cbor_body_and_maps_status() {
    let script = Rc::new(RefCell::new(Script::default()));
    let map = Value::Map(vec![(iv(1), iv(7))]);
    let mut reply = vec![0u8];
    reply.extend_from_slice(&cbor::encode(&map));
    let mut f = CID.to_vec();
    f.extend_from_slice(&[0x90, 0, reply.len() as u8]);
    f.extend_from_slice(&reply);
    script.borrow_mut().incoming.push_back(pad(f));
    let mut f2 = CID.to_vec();
    f2.extend_from_slice(&[0x90, 0, 1, 0x36]);
    script.borrow_mut().incoming.push_back(pad(f2));
    let mut ctap = ctap_with(&script);
    let cancel = AtomicBool::new(false);
    let mut ka = |_| {};
    let v = ctap
        .call(0x0A, Some(&map), &mut ctl(&cancel, &mut ka))
        .unwrap()
        .unwrap();
    assert_eq!(cbor::as_u64(cbor::get(&v, 1).unwrap()), Some(7));
    let sent = script.borrow().written[0].clone();
    assert_eq!(sent[4], 0x90);
    assert_eq!(sent[7], 0x0A);
    let e = ctap
        .call(0x0A, None, &mut ctl(&cancel, &mut ka))
        .unwrap_err();
    assert_eq!(e, CtapErr::Status(0x36));
}

#[test]
fn open_checks_the_nonce_echo() {
    let script = Rc::new(RefCell::new(Script::default()));
    let mut bad = vec![0xff; 4];
    bad.extend_from_slice(&[0x86, 0, 17]);
    bad.extend_from_slice(&[0u8; 8]);
    bad.extend_from_slice(&[5, 6, 7, 8]);
    bad.resize(64, 0);
    script.borrow_mut().incoming.push_back(bad);
    let r = Ctap::open(Box::new(ScriptLink(script.clone())));
    assert!(r.is_err());
}
