# rsk-gui

I flashed [RS-Key](https://github.com/TheMaxMur/RS-Key) onto a TenStar RP2350-USB board to use as a YubiKey-style security key. The terminal dashboard that comes with RS-Key (`rsk-tui`) felt clunky, and Chrome can't talk to the key at all: it blocks WebHID on the FIDO usage page, and WebUSB can't claim HID or smart-card interfaces. So I wrote a desktop app in Rust and egui.

It talks to the key directly over USB HID (FIDO) and PC/SC (the smart-card applets), the same way `rsk` and `rsk-tui` do.

![The LED page, with live previews of each effect](docs/led.png)

## What it does

- Overview of the key: identity, PIN state, secure boot, seed backup, and which applets answer.
- Passkeys: unlock with your FIDO2 PIN, see which sites have a passkey, delete one.
- Authenticator codes: list the OATH accounts on the key, show live TOTP codes with a countdown, generate HOTP codes, add an account from an `otpauth://` link or a base32 secret, import a whole Google Authenticator export (load a screenshot or photo of each QR code, or paste the `otpauth-migration://` text, then rename accounts and tick which to copy), export every account back out as Google Authenticator QR codes, delete one.
- Audit log: read the key's journal, grouped by power cycle. Verify identity says so when the board has no OTP device key yet.
- PIV and OpenPGP: status (PIN attempts left, keys loaded), change the PIV PIN and PUK, unblock the PIV PIN, change the OpenPGP user and admin PINs, set the reset code and unblock the user PIN. A built-in gpg help section lists the commands for making keys, backing up the public key and signing git commits. You can also make the three keys on the card (Ed25519 signing and login, Curve25519 encryption), set the touch policy and public key address, and export the public key as an `.asc` file. The exported key is built from what the card holds and signed by the card, and `gpg` accepts it. RSA keys and importing an existing key still go through `gpg`.
- LED: animated previews of what the key's light does in each state, and controls for effect, colour, brightness and speed.

![Authenticator details on the Passkeys page](docs/passkeys.png)

Everything that writes to the key (deleting a passkey, adding or deleting an OATH account, changing the LED) sits behind a confirmation that names what it's about to do. The app never retries a wrong PIN, shows how many attempts are left, and drops its PIN session after two idle minutes.

The Security page can set or change the passkey PIN, blink the LED to identify a key and reboot it into BOOTSEL. I left some things out on purpose: factory reset, seed backup and restore, and the OTP and secure-boot fuse commands. Those stay in the `rsk` command-line tool.

## Status

The read-only pages are tested against a real TenStar RP2350-USB running RS-Key v0.5.0. The PIN-gated pages and everything that writes to the key are tested against the RS-Key software emulator, not yet on real hardware. Treat them with that in mind, and try the PIN pages with a spare key or a PIN you can afford to get wrong.

Linux is the only platform I've run it on.

## Build

```sh
git clone https://github.com/simonantonio/rsk-gui
cd rsk-gui
cargo build --release
```

The repository uses SHA-256 object hashes, so you need a recent git to clone it. `model.rs`, `device.rs` and their test files in `src/upstream/` are copied unchanged from `rsk-tui` in RS-Key v0.5.0 (commit 174509c), and cargo fetches RS-Key's `rsk-slip39`, `p256` and `crypto-bigint` from the same tag.

You need `pcscd` running, a udev rule that lets your user open the key's FIDO device, and the usual X11 or Wayland libraries. On Arch that means `pcsclite` and `ccid`, plus `sudo systemctl enable --now pcscd.socket`.

```sh
./target/release/rsk-gui
./target/release/rsk-gui --no-device
./target/release/rsk-gui --emu 127.0.0.1:7799
```

`--no-device` shows the empty state. `--emu` points the app at an RS-Key emulator over TCP (`RSK_EMU` and `RSK_EMU_CCID` do the same) and puts an orange EMULATOR chip in the sidebar so it can't be mistaken for hardware.

Shortcuts: F5 refreshes, Ctrl+1 to Ctrl+7 switch pages, Ctrl+L locks the PIN session, Ctrl+F filters.

`cargo test --release` runs the unit tests. The end-to-end test needs `RSK_EMU_BIN` set to a built `rsk-emu` and skips itself without it.

## Licence

AGPL-3.0-only, the same as RS-Key, because the app includes RS-Key code. See `LICENSE`.

Not affiliated with Yubico or the RS-Key project.

## Exporting accounts

A stock RS-Key never gives a secret back, so Export only works on a key running my fork with the `oath-export` feature built in (`scripts/build.sh --features oath-export` in https://github.com/simonantonio/RS-Key, branch `oath-export`). It asks for the OATH PIN, which is separate from the FIDO PIN, then one press of BOOT for the whole export, then draws the QR codes. They stay on screen for two minutes and nothing is written to disk.
