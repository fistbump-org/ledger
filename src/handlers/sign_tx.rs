//! SIGN_TX APDU handler.
//!
//! Chunked APDU layout (P1 = chunk index, P2 = `0x80` for "more", `0x00` for "last"):
//!
//! | Chunk | Data                                                                              |
//! | ----- | --------------------------------------------------------------------------------- |
//! | 0     | BIP-32 path: `count(1) || components[count] (BE u32)`                             |
//! | 1     | metadata: `input_index(4 BE) || value(8 LE) || sighash_type(1)` then tx bytes     |
//! | 2..3  | tx bytes (continuation, if the unsigned tx didn't fit in chunk 1)                 |
//!
//! The unsigned tx is parsed once on the last chunk via `fistbump::tx::Tx::parse`,
//! the BIP-143-style preimage is built via `fistbump::sighash::SighashContext`,
//! BLAKE2b-256-hashed, signed with secp256k1 (low-S). Response is
//! `compact_64(r||s) || sighash_type || pk_len(1) || compressed_pk(33)` — 99 bytes.
//! Returning the pubkey here lets the host build the witness without firing a
//! second `GET_PUBKEY` APDU right after the post-sign NBGL status screen, which
//! was hanging the device.

use alloc::vec::Vec;

use ledger_device_sdk::ecc::{Secp256k1, SeedDerive};
use ledger_device_sdk::io::{Command, CommandResponse};
use ledger_device_sdk::libcall::swap::CreateTxParams;
use ledger_device_sdk::nbgl::NbglHomeAndSettings;

use crate::app_ui::sign::ui_display_tx;
use crate::fistbump::{address as fb_address, blake2b, sighash::SighashContext, tx::Tx, Network};
use crate::utils::{get_pubkey_from_path, Bip32Path};
use crate::AppSW;

const METADATA_LEN: usize = 4 + 8 + 1; // input_index(4 BE) + value(8 LE) + sighash_type(1)
const MAX_TX_LEN: usize = 1024;

pub struct TxContext<'a> {
    raw_tx: Vec<u8>,
    path: Bip32Path,
    input_index: u32,
    value: u64,
    sighash_type: u8,
    review_finished: bool,
    pub home: NbglHomeAndSettings,
    pub swap_params: Option<&'a CreateTxParams>,
}

impl<'a> TxContext<'a> {
    pub fn new() -> TxContext<'a> {
        TxContext {
            raw_tx: Vec::new(),
            path: Default::default(),
            input_index: 0,
            value: 0,
            sighash_type: 0x01,
            review_finished: false,
            home: Default::default(),
            swap_params: None,
        }
    }

    pub fn new_with_swap(params: &'a CreateTxParams) -> TxContext<'a> {
        let mut ctx = Self::new();
        ctx.swap_params = Some(params);
        ctx
    }

    pub fn finished(&self) -> bool {
        self.review_finished
    }

    fn reset(&mut self) {
        self.raw_tx.clear();
        self.path = Default::default();
        self.input_index = 0;
        self.value = 0;
        self.sighash_type = 0x01;
        self.review_finished = false;
    }
}

pub fn handler_sign_tx<'a>(
    command: Command<'a>,
    chunk: u8,
    more: bool,
    ctx: &mut TxContext,
) -> Result<CommandResponse<'a>, AppSW> {
    let data = command.get_data();

    if chunk == 0 {
        ctx.reset();
        ctx.path = data.try_into()?;
        return Ok(command.into_response());
    }

    if chunk == 1 {
        if data.len() < METADATA_LEN {
            return Err(AppSW::TxWrongLength);
        }
        ctx.input_index = u32::from_be_bytes(data[0..4].try_into().unwrap());
        ctx.value = u64::from_le_bytes(data[4..12].try_into().unwrap());
        ctx.sighash_type = data[12];
        let tx_bytes = &data[METADATA_LEN..];
        if tx_bytes.len() > MAX_TX_LEN {
            return Err(AppSW::TxWrongLength);
        }
        ctx.raw_tx.extend_from_slice(tx_bytes);
    } else {
        if ctx.raw_tx.len() + data.len() > MAX_TX_LEN {
            return Err(AppSW::TxWrongLength);
        }
        ctx.raw_tx.extend_from_slice(data);
    }

    if more {
        ctx.review_finished = false;
        return Ok(command.into_response());
    }

    finalize(command, ctx)
}

fn finalize<'a>(
    command: Command<'a>,
    ctx: &mut TxContext,
) -> Result<CommandResponse<'a>, AppSW> {
    let tx = Tx::parse(&ctx.raw_tx)?;

    let input_index = ctx.input_index as usize;
    if input_index >= tx.inputs.len() {
        return Err(AppSW::TxParsingFail);
    }

    // Derive our pubkey to (a) build the P2WPKH script_code, (b) sanity-check
    // the wallet picked the right input for us. We do NOT verify that the input
    // actually spends from our address — that's the wallet's job.
    let pubkey_uncomp = get_pubkey_from_path(&ctx.path)?;
    let compressed = fb_address::compress_pubkey(&pubkey_uncomp);
    let pubkey_hash = blake2b::blake2b_160(&compressed);
    let script_code = build_p2wpkh_script_code(&pubkey_hash);

    let network = network_for_path(&ctx.path);
    let total_out: u128 = tx.outputs.iter().map(|o| o.value as u128).sum();
    let fee = (ctx.value as u128).saturating_sub(total_out) as u64;

    let comm = command.into_comm();
    let approved = if let Some(_params) = ctx.swap_params {
        // v0.1: swap mode bypasses UI but is otherwise unwired — treat as approved.
        // TODO: validate against CreateTxParams.
        true
    } else {
        ui_display_tx(comm, network, &tx, fee, ctx.sighash_type)?
    };
    ctx.review_finished = true;
    if !approved {
        return Err(AppSW::Deny);
    }

    let sighash = SighashContext {
        tx: &tx,
        input_index,
        script_code: &script_code,
        value: ctx.value,
        sighash_type: ctx.sighash_type,
    }
    .compute();

    let (der, der_len, _parity) = Secp256k1::derive_from_path(ctx.path.as_ref())
        .deterministic_sign(&sighash)
        .map_err(|_| AppSW::TxSignFail)?;
    let der_slice = &der[..der_len as usize];
    let compact = der_to_compact(der_slice).ok_or(AppSW::TxSignFail)?;

    let mut response = comm.begin_response();
    response.append(&compact)?;
    response.append(&[ctx.sighash_type])?;
    response.append(&[compressed.len() as u8])?;
    response.append(&compressed)?;
    Ok(response)
}

fn network_for_path(path: &Bip32Path) -> Network {
    match path.as_ref().get(1).copied() {
        Some(0x80000001) => Network::Testnet,
        _ => Network::Mainnet,
    }
}

/// P2WPKH script_code: `OP_DUP OP_BLAKE160 <push20> <hash> OP_EQUALVERIFY OP_CHECKSIG`.
/// Mirrors `fbd/Sources/Script/Script.swift::p2pkh`.
fn build_p2wpkh_script_code(pubkey_hash: &[u8; 20]) -> [u8; 25] {
    let mut s = [0u8; 25];
    s[0] = 0x76; // OP_DUP
    s[1] = 0xc0; // OP_BLAKE160 (Fistbump-specific; Bitcoin uses 0xa9 OP_HASH160)
    s[2] = 0x14; // push 20 bytes
    s[3..23].copy_from_slice(pubkey_hash);
    s[23] = 0x88; // OP_EQUALVERIFY
    s[24] = 0xac; // OP_CHECKSIG
    s
}

/// Convert a BIP-66 DER-encoded ECDSA signature to compact 64-byte `r || s`.
///
/// DER layout: `0x30 LEN 0x02 RLEN R 0x02 SLEN S`.
/// Both R and S may be left-padded with `0x00` to disambiguate sign — strip any
/// leading zero before right-aligning into the 32-byte field.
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
