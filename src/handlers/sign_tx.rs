//! SIGN_TX state machine.
//!
//! PSBT-style multi-step flow driven by the host. Sub-ops (selected via P1):
//!
//! | P1    | Op           | Payload                                                                              |
//! | ----- | ------------ | ------------------------------------------------------------------------------------ |
//! | 0x00  | `BEGIN`      | `tx_version(4 LE) \|\| input_count(varint) \|\| output_count(varint) \|\| locktime(4 LE)` |
//! | 0x01  | `ADD_INPUT`  | `prev_hash(32) \|\| prev_idx(4 LE) \|\| seq(4 LE) \|\| value(8 LE) \|\| sighash(1) \|\| path_len(1) \|\| path[path_len*4 BE] \|\| script_kind(1)` |
//! | 0x02  | `ADD_OUTPUT` | chunked (P2 MORE/LAST): `value(8 LE) \|\| addr_version(1) \|\| addr_len(1) \|\| addr_hash[·] \|\| covenant_kind(1) \|\| covenant_items(varint) \|\| items[·]` |
//! | 0x03  | `REVIEW`     | empty → shows outputs + `sum(input_values) − sum(output_values)` fee, waits on user approval |
//! | 0x04  | `SIGN_INPUT` | `input_index(4 BE)` → returns `sig(64) \|\| sighash_byte(1) \|\| pk_len(1) \|\| pk[·]` |
//!
//! The host builds the tx, streams it in structured form, the device sums
//! input & output values itself (so the fee display is trustworthy even
//! for multi-input txs), shows the review once, and signs each input on
//! demand after approval — same UX as Bitcoin's PSBT flow.
//!
//! `script_kind` in `ADD_INPUT`: `0x00` = P2WPKH (implemented). `0x01` =
//! P2WSH (reserved for multisig; rejected for now until the script parser
//! lands).

use alloc::vec::Vec;

use ledger_device_sdk::ecc::{Secp256k1, SeedDerive};
use ledger_device_sdk::io::{Command, CommandResponse};
use ledger_device_sdk::libcall::swap::CreateTxParams;
use ledger_device_sdk::nbgl::NbglHomeAndSettings;

use crate::app_ui::sign::ui_display_tx;
use crate::fistbump::{
    address as fb_address, blake2b,
    sighash::SighashContext,
    tx::{Address, Covenant, Input, Outpoint, Output, Tx},
    Network,
};
use crate::utils::{get_pubkey_from_path, Bip32Path};
use crate::AppSW;

/// Per-input metadata supplied by the host alongside the structural tx data.
/// `value` and `sighash_type` feed the BIP-143 sighash preimage; `path` picks
/// the signing key.
#[derive(Default, Clone)]
struct InputMeta {
    path: Bip32Path,
    value: u64,
    sighash_type: u8,
    script_kind: u8,
}

const SCRIPT_KIND_P2WPKH: u8 = 0x00;

/// Signing session state machine.
#[derive(Default, PartialEq, Eq, Clone, Copy, Debug)]
enum Phase {
    /// No session in progress. Accepts `BEGIN`.
    #[default]
    Idle,
    /// `BEGIN` received; collecting inputs. Accepts `ADD_INPUT`.
    CollectInputs,
    /// All inputs received; collecting outputs. Accepts `ADD_OUTPUT`
    /// (unless `output_count == 0`, in which case `REVIEW` is expected).
    CollectOutputs,
    /// All inputs + outputs received. Accepts `REVIEW`.
    PendingReview,
    /// User approved. Accepts `SIGN_INPUT` (any number).
    Signing,
}

pub struct TxContext<'a> {
    phase: Phase,
    tx_version: u32,
    input_count: u32,
    output_count: u32,
    locktime: u32,
    inputs: Vec<Input>,
    input_metas: Vec<InputMeta>,
    outputs: Vec<Output>,
    /// Reassembly buffer for multi-chunk `ADD_OUTPUT` (covenants with DNS
    /// records can exceed a single APDU's 240-byte data limit).
    pending_output_buf: Vec<u8>,
    /// Fingerprint of the approved signing session. Defense-in-depth: the
    /// state machine already rejects `SIGN_INPUT` pre-approval, but this
    /// guards against logic bugs — if the session's input/output data
    /// changes without a fresh REVIEW approval, the fingerprint mismatches
    /// and we refuse to sign.
    approved_fingerprint: Option<[u8; 32]>,
    review_finished: bool,
    pub home: NbglHomeAndSettings,
    pub swap_params: Option<&'a CreateTxParams>,
}

impl<'a> TxContext<'a> {
    pub fn new() -> TxContext<'a> {
        TxContext {
            phase: Phase::Idle,
            tx_version: 0,
            input_count: 0,
            output_count: 0,
            locktime: 0,
            inputs: Vec::new(),
            input_metas: Vec::new(),
            outputs: Vec::new(),
            pending_output_buf: Vec::new(),
            approved_fingerprint: None,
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
        self.phase = Phase::Idle;
        self.tx_version = 0;
        self.input_count = 0;
        self.output_count = 0;
        self.locktime = 0;
        self.inputs.clear();
        self.input_metas.clear();
        self.outputs.clear();
        self.pending_output_buf.clear();
        self.approved_fingerprint = None;
        self.review_finished = false;
    }

    /// Build the `Tx` view (structural: inputs = outpoint+seq, outputs as-is)
    /// the sighash builder expects.
    fn as_tx(&self) -> Tx {
        Tx {
            version: self.tx_version,
            inputs: self.inputs.clone(),
            outputs: self.outputs.clone(),
            locktime: self.locktime,
        }
    }
}

// ─── BEGIN ─────────────────────────────────────────────────────────────────

pub fn handler_sign_begin<'a>(
    command: Command<'a>,
    ctx: &mut TxContext,
) -> Result<CommandResponse<'a>, AppSW> {
    let data = command.get_data();
    let mut r = Reader::new(data);
    let version = r.read_u32_le()?;
    let n_in = r.read_varint()?;
    let n_out = r.read_varint()?;
    let locktime = r.read_u32_le()?;
    if !r.is_empty() {
        return Err(AppSW::TxWrongLength);
    }
    // Guard against absurdly large counts that would OOM the device.
    if n_in == 0 || n_in > 256 || n_out > 256 {
        return Err(AppSW::TxParsingFail);
    }

    ctx.reset();
    ctx.phase = Phase::CollectInputs;
    ctx.tx_version = version;
    ctx.input_count = n_in as u32;
    ctx.output_count = n_out as u32;
    ctx.locktime = locktime;
    ctx.inputs.reserve(n_in as usize);
    ctx.input_metas.reserve(n_in as usize);
    ctx.outputs.reserve(n_out as usize);
    Ok(command.into_response())
}

// ─── ADD_INPUT ─────────────────────────────────────────────────────────────

pub fn handler_sign_add_input<'a>(
    command: Command<'a>,
    ctx: &mut TxContext,
) -> Result<CommandResponse<'a>, AppSW> {
    if ctx.phase != Phase::CollectInputs {
        return Err(AppSW::WrongState);
    }
    let data = command.get_data();
    let mut r = Reader::new(data);
    let prev_hash: [u8; 32] = r.read_array::<32>()?;
    let prev_index = r.read_u32_le()?;
    let sequence = r.read_u32_le()?;
    let value = r.read_u64_le()?;
    let sighash_type = r.read_u8()?;
    let path_len = r.read_u8()? as usize;
    if path_len == 0 || path_len > 10 {
        return Err(AppSW::TxParsingFail);
    }
    let mut path_words = [0u32; 10];
    for slot in path_words.iter_mut().take(path_len) {
        *slot = r.read_u32_be()?;
    }
    let script_kind = r.read_u8()?;
    if !r.is_empty() {
        return Err(AppSW::TxWrongLength);
    }
    if script_kind != SCRIPT_KIND_P2WPKH {
        // P2WSH / multisig planned for phase 2.
        return Err(AppSW::TxParsingFail);
    }

    let path = Bip32Path::from_raw(&path_words[..path_len])?;

    ctx.inputs.push(Input {
        outpoint: Outpoint {
            hash: prev_hash,
            index: prev_index,
        },
        sequence,
    });
    ctx.input_metas.push(InputMeta {
        path,
        value,
        sighash_type,
        script_kind,
    });

    if ctx.inputs.len() as u32 == ctx.input_count {
        ctx.phase = if ctx.output_count == 0 {
            Phase::PendingReview
        } else {
            Phase::CollectOutputs
        };
    }
    Ok(command.into_response())
}

// ─── ADD_OUTPUT ────────────────────────────────────────────────────────────

pub fn handler_sign_add_output<'a>(
    command: Command<'a>,
    more: bool,
    ctx: &mut TxContext,
) -> Result<CommandResponse<'a>, AppSW> {
    if ctx.phase != Phase::CollectOutputs {
        return Err(AppSW::WrongState);
    }
    let data = command.get_data();
    // Cap to a comfortable ceiling; covenants with a typical DNS-records
    // blob top out around 700 bytes, and Fistbump outputs are single-script.
    if ctx.pending_output_buf.len() + data.len() > 2048 {
        return Err(AppSW::TxWrongLength);
    }
    ctx.pending_output_buf.extend_from_slice(data);
    if more {
        return Ok(command.into_response());
    }

    // Last chunk: parse the full output and append.
    let output = parse_output(&ctx.pending_output_buf)?;
    ctx.pending_output_buf.clear();
    ctx.outputs.push(output);

    if ctx.outputs.len() as u32 == ctx.output_count {
        ctx.phase = Phase::PendingReview;
    }
    Ok(command.into_response())
}

// ─── REVIEW ────────────────────────────────────────────────────────────────

pub fn handler_sign_review<'a>(
    command: Command<'a>,
    ctx: &mut TxContext,
) -> Result<CommandResponse<'a>, AppSW> {
    if ctx.phase != Phase::PendingReview {
        return Err(AppSW::WrongState);
    }
    if !command.get_data().is_empty() {
        return Err(AppSW::TxWrongLength);
    }

    let tx = ctx.as_tx();
    let sighash_type = ctx.input_metas[0].sighash_type;

    // Fee is the arithmetic difference of totals we saw from the host.
    // Because the device accumulates its OWN view of values (not parsed
    // from raw tx bytes), this number is trustworthy: the host cannot
    // trick the user by under-reporting one input's value while getting
    // sigs valid against a different actual UTXO value — a value mismatch
    // corrupts the BIP-143 preimage and consensus rejects.
    let sum_in: u128 = ctx.input_metas.iter().map(|m| m.value as u128).sum();
    let sum_out: u128 = tx.outputs.iter().map(|o| o.value as u128).sum();
    let fee = sum_in.saturating_sub(sum_out) as u64;

    let network = network_for_path(&ctx.input_metas[0].path);
    let comm = command.into_comm();
    let approved = if let Some(_params) = ctx.swap_params {
        // v0.1: swap mode bypasses UI but is otherwise unwired.
        true
    } else {
        ui_display_tx(comm, network, &tx, fee, sighash_type)?
    };
    ctx.review_finished = true;
    if !approved {
        ctx.reset();
        return Err(AppSW::Deny);
    }
    ctx.approved_fingerprint = Some(session_fingerprint(ctx));
    ctx.phase = Phase::Signing;
    Ok(comm.begin_response())
}

// ─── SIGN_INPUT ────────────────────────────────────────────────────────────

pub fn handler_sign_input<'a>(
    command: Command<'a>,
    ctx: &mut TxContext,
) -> Result<CommandResponse<'a>, AppSW> {
    if ctx.phase != Phase::Signing {
        return Err(AppSW::WrongState);
    }
    let data = command.get_data();
    if data.len() != 4 {
        return Err(AppSW::TxWrongLength);
    }
    let idx = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
    if idx >= ctx.inputs.len() {
        return Err(AppSW::TxParsingFail);
    }

    // Re-verify the approved session hasn't been mutated under us.
    let expected = ctx
        .approved_fingerprint
        .as_ref()
        .ok_or(AppSW::WrongState)?;
    let actual = session_fingerprint(ctx);
    if *expected != actual {
        return Err(AppSW::WrongState);
    }

    let meta = &ctx.input_metas[idx];
    let tx = ctx.as_tx();

    let pubkey_uncomp = get_pubkey_from_path(&meta.path)?;
    let compressed = fb_address::compress_pubkey(&pubkey_uncomp);
    let pubkey_hash = blake2b::blake2b_160(&compressed);
    let script_code = build_p2wpkh_script_code(&pubkey_hash);

    let sighash = SighashContext {
        tx: &tx,
        input_index: idx,
        script_code: &script_code,
        value: meta.value,
        sighash_type: meta.sighash_type,
    }
    .compute();

    let (der, der_len, _parity) = Secp256k1::derive_from_path(meta.path.as_ref())
        .deterministic_sign(&sighash)
        .map_err(|_| AppSW::TxSignFail)?;
    let der_slice = &der[..der_len as usize];
    let compact = der_to_compact(der_slice).ok_or(AppSW::TxSignFail)?;

    let comm = command.into_comm();
    let mut response = comm.begin_response();
    response.append(&compact)?;
    response.append(&[meta.sighash_type])?;
    response.append(&[compressed.len() as u8])?;
    response.append(&compressed)?;
    Ok(response)
}

// ─── Helpers ───────────────────────────────────────────────────────────────

/// BLAKE2b-256 over a deterministic encoding of the session's input and
/// output data. Used to detect tampering between REVIEW approval and
/// subsequent SIGN_INPUT calls.
fn session_fingerprint(ctx: &TxContext) -> [u8; 32] {
    let mut buf: Vec<u8> = Vec::with_capacity(256);
    buf.extend_from_slice(&ctx.tx_version.to_le_bytes());
    buf.extend_from_slice(&ctx.locktime.to_le_bytes());
    for (input, meta) in ctx.inputs.iter().zip(ctx.input_metas.iter()) {
        buf.extend_from_slice(&input.outpoint.hash);
        buf.extend_from_slice(&input.outpoint.index.to_le_bytes());
        buf.extend_from_slice(&input.sequence.to_le_bytes());
        buf.extend_from_slice(&meta.value.to_le_bytes());
        buf.push(meta.sighash_type);
        buf.push(meta.script_kind);
        let path = meta.path.as_ref();
        buf.push(path.len() as u8);
        for w in path {
            buf.extend_from_slice(&w.to_be_bytes());
        }
    }
    for out in &ctx.outputs {
        buf.extend_from_slice(&out.value.to_le_bytes());
        match &out.address {
            Address::P2WPKH(h) => {
                buf.push(0);
                buf.push(20);
                buf.extend_from_slice(h);
            }
            Address::P2WSH(h) => {
                buf.push(0);
                buf.push(32);
                buf.extend_from_slice(h);
            }
        }
        buf.push(out.covenant.kind);
        buf.push(out.covenant.items.len() as u8);
        for item in &out.covenant.items {
            let len = item.len() as u32;
            buf.extend_from_slice(&len.to_le_bytes());
            buf.extend_from_slice(item);
        }
    }
    blake2b::blake2b_256(&buf)
}

/// Parse one ADD_OUTPUT payload: `value || addr_version || addr_len || addr
/// || covenant_kind || covenant_items_count || [items]`.
fn parse_output(buf: &[u8]) -> Result<Output, AppSW> {
    let mut r = Reader::new(buf);
    let value = r.read_u64_le()?;
    let addr_version = r.read_u8()?;
    if addr_version != 0 {
        return Err(AppSW::TxParsingFail);
    }
    let addr_len = r.read_u8()? as usize;
    let address = match addr_len {
        20 => Address::P2WPKH(r.read_array::<20>()?),
        32 => Address::P2WSH(r.read_array::<32>()?),
        _ => return Err(AppSW::TxParsingFail),
    };
    let kind = r.read_u8()?;
    let n_items = r.read_varint()? as usize;
    if n_items > 16 {
        return Err(AppSW::TxParsingFail);
    }
    let mut items: Vec<Vec<u8>> = Vec::with_capacity(n_items);
    for _ in 0..n_items {
        let item_len = r.read_varint()? as usize;
        items.push(r.read_bytes(item_len)?.to_vec());
    }
    if !r.is_empty() {
        return Err(AppSW::TxWrongLength);
    }
    Ok(Output {
        value,
        address,
        covenant: Covenant { kind, items },
    })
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

/// DER → compact `r || s` (32-byte each, left-padded). See BIP-66 for the
/// DER layout. Returns `None` if the DER is malformed or either integer
/// exceeds 32 bytes after stripping the leading zero pad.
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

// ─── Tiny byte reader ──────────────────────────────────────────────────────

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

    fn read_u32_le(&mut self) -> Result<u32, AppSW> {
        let b = self.need(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u32_be(&mut self) -> Result<u32, AppSW> {
        let b = self.need(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64_le(&mut self) -> Result<u64, AppSW> {
        let b = self.need(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], AppSW> {
        let s = self.need(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(s);
        Ok(out)
    }

    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], AppSW> {
        self.need(n)
    }

    /// Compact-size varint (Bitcoin style) — same encoding Fistbump uses.
    fn read_varint(&mut self) -> Result<u64, AppSW> {
        let first = self.read_u8()?;
        Ok(match first {
            0xff => self.read_u64_le()?,
            0xfe => self.read_u32_le()? as u64,
            0xfd => {
                let b = self.need(2)?;
                u16::from_le_bytes([b[0], b[1]]) as u64
            }
            n => n as u64,
        })
    }
}
