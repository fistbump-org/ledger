//! Fistbump witness-only transaction parser.
//!
//! Mirrors `fbd/Sources/Protocol/Transaction.swift` and
//! `fbd/Sources/Protocol/Input.swift` byte layouts.
//!
//! v0.1 scope: parse a complete unsigned tx as one buffer, expose enough state
//! for the sighash builder. Streaming parse from chunked APDU input is the
//! caller's job — `handler_sign_tx` accumulates chunks into a `Vec<u8>` and
//! calls `Tx::parse` once on the assembled buffer.

use alloc::vec::Vec;

use crate::AppSW;

/// Hash + index — the 36-byte outpoint reference inside an input.
#[derive(Clone, Copy, Debug)]
pub struct Outpoint {
    pub hash: [u8; 32],
    pub index: u32,
}

/// 40 bytes on the wire: outpoint(36) + sequence(4 LE).
#[derive(Clone, Copy, Debug)]
pub struct Input {
    pub outpoint: Outpoint,
    pub sequence: u32,
}

/// An output's covenant — empty for plain transfers, non-empty for name auctions.
/// We store the raw bytes so the sighash digest sees the exact serialization.
#[derive(Clone, Debug)]
pub struct Covenant {
    pub kind: u8,
    pub items: Vec<Vec<u8>>,
}

impl Covenant {
    pub fn is_none(&self) -> bool {
        self.kind == 0 && self.items.is_empty()
    }
}

#[derive(Clone, Debug)]
pub struct Output {
    pub value: u64,
    /// Address in its on-chain form: `[version_byte, hash...]` (20 or 32 bytes payload).
    pub address: Address,
    pub covenant: Covenant,
}

#[derive(Clone, Debug)]
pub enum Address {
    P2WPKH([u8; 20]),
    P2WSH([u8; 32]),
}

#[derive(Clone, Debug)]
pub struct Tx {
    pub version: u32,
    pub inputs: Vec<Input>,
    pub outputs: Vec<Output>,
    pub locktime: u32,
}

impl Tx {
    /// Parse an unsigned tx from its on-chain serialization (no witnesses).
    pub fn parse(buf: &[u8]) -> Result<Self, AppSW> {
        let mut r = Cursor::new(buf);
        let version = r.read_u32_le()?;
        let n_in = r.read_varint()? as usize;
        let mut inputs = Vec::with_capacity(n_in);
        for _ in 0..n_in {
            inputs.push(Input {
                outpoint: Outpoint {
                    hash: r.read_array::<32>()?,
                    index: r.read_u32_le()?,
                },
                sequence: r.read_u32_le()?,
            });
        }
        let n_out = r.read_varint()? as usize;
        let mut outputs = Vec::with_capacity(n_out);
        for _ in 0..n_out {
            outputs.push(Output::parse(&mut r)?);
        }
        let locktime = r.read_u32_le()?;
        Ok(Tx { version, inputs, outputs, locktime })
    }
}

impl Output {
    fn parse(r: &mut Cursor<'_>) -> Result<Self, AppSW> {
        let value = r.read_u64_le()?;
        let address = Address::parse(r)?;
        let covenant = Covenant::parse(r)?;
        Ok(Output { value, address, covenant })
    }
}

impl Address {
    /// On-chain layout (per fbd `Address.write`): version(1) || hashLen(1) || hash[hashLen].
    /// v0.1 only knows version 0 with a 20-byte (P2WPKH) or 32-byte (P2WSH) program.
    fn parse(r: &mut Cursor<'_>) -> Result<Self, AppSW> {
        let version = r.read_u8()?;
        if version != 0 {
            return Err(AppSW::TxParsingFail);
        }
        let len = r.read_u8()? as usize;
        match len {
            20 => Ok(Address::P2WPKH(r.read_array::<20>()?)),
            32 => Ok(Address::P2WSH(r.read_array::<32>()?)),
            _ => Err(AppSW::TxParsingFail),
        }
    }
}

impl Covenant {
    fn parse(r: &mut Cursor<'_>) -> Result<Self, AppSW> {
        let kind = r.read_u8()?;
        let n = r.read_varint()? as usize;
        let mut items = Vec::with_capacity(n);
        for _ in 0..n {
            let item_len = r.read_varint()? as usize;
            items.push(r.read_bytes(item_len)?.to_vec());
        }
        Ok(Covenant { kind, items })
    }
}

/// Tiny streaming reader over a borrowed buffer.
struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn need(&mut self, n: usize) -> Result<&'a [u8], AppSW> {
        let end = self.pos.checked_add(n).ok_or(AppSW::TxParsingFail)?;
        if end > self.buf.len() {
            return Err(AppSW::TxParsingFail);
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, AppSW> {
        Ok(self.need(1)?[0])
    }

    fn read_u32_le(&mut self) -> Result<u32, AppSW> {
        let b = self.need(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64_le(&mut self) -> Result<u64, AppSW> {
        let b = self.need(8)?;
        Ok(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], AppSW> {
        let b = self.need(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(b);
        Ok(out)
    }

    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], AppSW> {
        self.need(n)
    }

    /// Bitcoin-style compact-size varint (used by Fistbump).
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
