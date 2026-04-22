//! SIGN_MESSAGE APDU handler.
//!
//! Single-shot APDU (INS=0x07, P1=0, P2=0).
//!
//! **Payload:** `path_len(1) || path[path_len * 4 BE] || msg_len(2 LE) || message[msg_len]`
//!
//! **Response:** `recovery_id(1) || sig_compact(64) || pubkey_compressed(33)` — 98 bytes.
//!
//! The device prepends `"fistbump signed message:\n"` to the message
//! (matching `fbd::RPCWalletHandlers::signmessage`), BLAKE2b-256 hashes
//! the result, shows the signer address + message preview, and on
//! approval signs the hash. The host combines the returned
//! `[recovery_id, sig]` into fbd's standard 65-byte recoverable
//! signature format.

use alloc::vec::Vec;

use ledger_device_sdk::ecc::{Secp256k1, SeedDerive};
use ledger_device_sdk::io::{Command, CommandResponse};

use crate::app_ui::message::ui_display_message;
use crate::fistbump::{address as fb_address, blake2b};
use crate::handlers::sign_tx::TxContext;
use crate::utils::{get_pubkey_from_path, Bip32Path};
use crate::AppSW;

const MESSAGE_PREFIX: &[u8] = b"fistbump signed message:\n";
const MAX_MESSAGE_LEN: usize = 512;

pub fn handler_sign_message<'a>(
    command: Command<'a>,
    _ctx: &mut TxContext,
) -> Result<CommandResponse<'a>, AppSW> {
    let data = command.get_data();
    let mut r = Reader::new(data);
    let path_len = r.read_u8()? as usize;
    if path_len == 0 || path_len > 10 {
        return Err(AppSW::TxParsingFail);
    }
    let mut path_words = [0u32; 10];
    for slot in path_words.iter_mut().take(path_len) {
        *slot = r.read_u32_be()?;
    }
    let msg_len = r.read_u16_le()? as usize;
    if msg_len > MAX_MESSAGE_LEN {
        return Err(AppSW::TxWrongLength);
    }
    let msg = r.read_bytes(msg_len)?.to_vec();
    if !r.is_empty() {
        return Err(AppSW::TxWrongLength);
    }
    let path = Bip32Path::from_raw(&path_words[..path_len])?;

    let mut preimage = Vec::with_capacity(MESSAGE_PREFIX.len() + msg.len());
    preimage.extend_from_slice(MESSAGE_PREFIX);
    preimage.extend_from_slice(&msg);
    let hash = blake2b::blake2b_256(&preimage);

    let comm = command.into_comm();
    let approved = ui_display_message(comm, &path, &msg)?;
    if !approved {
        return Err(AppSW::Deny);
    }

    let (der, der_len, parity) = Secp256k1::derive_from_path(path.as_ref())
        .deterministic_sign(&hash)
        .map_err(|_| AppSW::TxSignFail)?;
    let compact = der_to_compact(&der[..der_len as usize]).ok_or(AppSW::TxSignFail)?;

    // Recovery id's low bit is the Y-parity of R; the high bit flags x >=
    // curve order, which happens with probability ~2^-128 for random hashes.
    // Taking just the parity is correct for every signature anyone will
    // ever encounter, and the host verifier tries all 4 candidates anyway.
    let rec_id = parity as u8;

    let pubkey_uncomp = get_pubkey_from_path(&path)?;
    let compressed = fb_address::compress_pubkey(&pubkey_uncomp);

    let mut response = comm.begin_response();
    response.append(&[rec_id])?;
    response.append(&compact)?;
    response.append(&compressed)?;
    Ok(response)
}

fn der_to_compact(der: &[u8]) -> Option<[u8; 64]> {
    if der.len() < 8 || der[0] != 0x30 || der[2] != 0x02 {
        return None;
    }
    let r_len = der[3] as usize;
    let r_start: usize = 4;
    let r_end = r_start.checked_add(r_len)?;
    if der.len() < r_end + 2 || der[r_end] != 0x02 {
        return None;
    }
    let s_len = der[r_end + 1] as usize;
    let s_start = r_end + 2;
    let s_end = s_start.checked_add(s_len)?;
    if der.len() < s_end {
        return None;
    }
    let r = &der[r_start..r_end];
    let s = &der[s_start..s_end];
    let r_trim = if r.len() > 32 && r[0] == 0 { &r[1..] } else { r };
    let s_trim = if s.len() > 32 && s[0] == 0 { &s[1..] } else { s };
    if r_trim.len() > 32 || s_trim.len() > 32 {
        return None;
    }
    let mut out = [0u8; 64];
    out[32 - r_trim.len()..32].copy_from_slice(r_trim);
    out[64 - s_trim.len()..].copy_from_slice(s_trim);
    Some(out)
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }
    fn need(&mut self, n: usize) -> Result<&'a [u8], AppSW> {
        let end = self.pos.checked_add(n).ok_or(AppSW::TxWrongLength)?;
        if end > self.buf.len() {
            return Err(AppSW::TxWrongLength);
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn read_u8(&mut self) -> Result<u8, AppSW> {
        Ok(self.need(1)?[0])
    }
    fn read_u16_le(&mut self) -> Result<u16, AppSW> {
        let b = self.need(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn read_u32_be(&mut self) -> Result<u32, AppSW> {
        let b = self.need(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], AppSW> {
        self.need(n)
    }
}
