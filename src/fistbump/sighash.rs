//! BIP-143-style sighash preimage builder, hashed with BLAKE2b-256.
//!
//! Mirrors `fbd/Sources/Script/SigHash.swift:31-128`.

use alloc::vec::Vec;

use super::blake2b;
use super::tx::{Address, Covenant, Output, Tx};

/// Sighash type byte values used by Fistbump.
pub mod sighash_type {
    pub const ALL: u8 = 0x01;
    pub const NONE: u8 = 0x02;
    pub const SINGLE: u8 = 0x03;
    /// Fistbump-specific: mirrors the input index to an output index.
    pub const SINGLEREVERSE: u8 = 0x04;
    pub const NOINPUT: u8 = 0x40;
    pub const ANYONECANPAY: u8 = 0x80;
}

/// Inputs to a single signature: which input we're signing, the spent
/// output's `script_code` (varint-prefixed witness program for P2WPKH),
/// the value being spent, and which sighash type the wallet asked for.
pub struct SighashContext<'a> {
    pub tx: &'a Tx,
    pub input_index: usize,
    pub script_code: &'a [u8],
    pub value: u64,
    pub sighash_type: u8,
}

impl SighashContext<'_> {
    pub fn compute(&self) -> [u8; 32] {
        let inp = &self.tx.inputs[self.input_index];
        let mut buf: Vec<u8> = Vec::with_capacity(256);

        buf.extend_from_slice(&self.tx.version.to_le_bytes());
        buf.extend_from_slice(&self.hash_prevouts());
        buf.extend_from_slice(&self.hash_sequence());

        // outpoint of the input being signed (zeroed when NOINPUT is set).
        if self.sighash_type & sighash_type::NOINPUT != 0 {
            buf.extend_from_slice(&[0u8; 36]);
        } else {
            buf.extend_from_slice(&inp.outpoint.hash);
            buf.extend_from_slice(&inp.outpoint.index.to_le_bytes());
        }

        write_varint(&mut buf, self.script_code.len() as u64);
        buf.extend_from_slice(self.script_code);
        buf.extend_from_slice(&self.value.to_le_bytes());
        buf.extend_from_slice(&inp.sequence.to_le_bytes());

        buf.extend_from_slice(&self.hash_outputs());
        buf.extend_from_slice(&self.tx.locktime.to_le_bytes());
        buf.extend_from_slice(&(self.sighash_type as u32).to_le_bytes());

        blake2b::blake2b_256(&buf)
    }

    fn hash_prevouts(&self) -> [u8; 32] {
        // fbd: zeros if EITHER ANYONECANPAY or NOINPUT is set.
        if self.sighash_type & (sighash_type::ANYONECANPAY | sighash_type::NOINPUT) != 0 {
            return [0u8; 32];
        }
        let mut buf = Vec::with_capacity(self.tx.inputs.len() * 36);
        for inp in &self.tx.inputs {
            buf.extend_from_slice(&inp.outpoint.hash);
            buf.extend_from_slice(&inp.outpoint.index.to_le_bytes());
        }
        blake2b::blake2b_256(&buf)
    }

    fn hash_sequence(&self) -> [u8; 32] {
        let base = base_type(self.sighash_type);
        if self.sighash_type & sighash_type::ANYONECANPAY != 0
            || base == sighash_type::NONE
            || base == sighash_type::SINGLE
            || base == sighash_type::SINGLEREVERSE
        {
            return [0u8; 32];
        }
        let mut buf = Vec::with_capacity(self.tx.inputs.len() * 4);
        for inp in &self.tx.inputs {
            buf.extend_from_slice(&inp.sequence.to_le_bytes());
        }
        blake2b::blake2b_256(&buf)
    }

    fn hash_outputs(&self) -> [u8; 32] {
        let base = base_type(self.sighash_type);
        match base {
            sighash_type::ALL => {
                let mut buf = Vec::new();
                for out in &self.tx.outputs {
                    serialize_output(&mut buf, out);
                }
                blake2b::blake2b_256(&buf)
            }
            sighash_type::SINGLE | sighash_type::SINGLEREVERSE => {
                let idx = if base == sighash_type::SINGLEREVERSE {
                    self.tx
                        .outputs
                        .len()
                        .checked_sub(1)
                        .and_then(|last| last.checked_sub(self.input_index))
                } else {
                    Some(self.input_index)
                };
                match idx.and_then(|i| self.tx.outputs.get(i)) {
                    Some(out) => {
                        let mut buf = Vec::new();
                        serialize_output(&mut buf, out);
                        blake2b::blake2b_256(&buf)
                    }
                    None => [0u8; 32],
                }
            }
            // NONE or anything unexpected: zeros.
            _ => [0u8; 32],
        }
    }
}

fn base_type(t: u8) -> u8 {
    t & 0x1f
}

fn write_varint(buf: &mut Vec<u8>, n: u64) {
    if n < 0xfd {
        buf.push(n as u8);
    } else if n <= 0xffff {
        buf.push(0xfd);
        buf.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= 0xffff_ffff {
        buf.push(0xfe);
        buf.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        buf.push(0xff);
        buf.extend_from_slice(&n.to_le_bytes());
    }
}

fn serialize_output(buf: &mut Vec<u8>, out: &Output) {
    buf.extend_from_slice(&out.value.to_le_bytes());
    serialize_address(buf, &out.address);
    serialize_covenant(buf, &out.covenant);
}

fn serialize_address(buf: &mut Vec<u8>, addr: &Address) {
    // fbd `Address.write`: version(1) || hashLen(1) || hash.
    buf.push(0); // witness version 0
    match addr {
        Address::P2WPKH(h) => {
            buf.push(20);
            buf.extend_from_slice(h);
        }
        Address::P2WSH(h) => {
            buf.push(32);
            buf.extend_from_slice(h);
        }
    }
}

fn serialize_covenant(buf: &mut Vec<u8>, cov: &Covenant) {
    buf.push(cov.kind);
    write_varint(buf, cov.items.len() as u64);
    for item in &cov.items {
        write_varint(buf, item.len() as u64);
        buf.extend_from_slice(item);
    }
}
