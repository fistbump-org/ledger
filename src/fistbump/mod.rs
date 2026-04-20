//! Fistbump protocol primitives: addresses, transaction format, sighash.
//!
//! Mirrors `fbd/Sources/Protocol/` and `fbd/Sources/Script/` byte-for-byte.

pub mod address;
pub mod bech32_encode;
pub mod blake2b;
pub mod sighash;
pub mod tx;

/// SLIP-44 coin type used in BIP-32 paths: `m/44'/14159'/...`.
pub const SLIP44_COIN_TYPE: u32 = 14159;

/// Fistbump network — selects the bech32 HRP and is part of the BIP-32 path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    Mainnet,
    Testnet,
    Regtest,
    Simnet,
}

impl Network {
    pub const fn hrp(self) -> &'static str {
        match self {
            Network::Mainnet => "fb",
            Network::Testnet => "ft",
            Network::Regtest => "fr",
            Network::Simnet => "fs",
        }
    }
}
