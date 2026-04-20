//! Bech32 (BIP-173) address encoding for Fistbump witness-v0 outputs.
//!
//! Fistbump uses the same witness-v0 bech32 scheme as Bitcoin SegWit,
//! just with HRPs `fb` / `ft` / `fr` / `fs` instead of `bc` / `tb`.

use alloc::string::String;

use bech32::Hrp;

use super::Network;

/// Encode a 20-byte P2WPKH witness program as a bech32 address.
///
/// Both inputs are statically valid (HRP is a constant; program is exactly 20 bytes),
/// so the underlying encoder cannot fail.
pub fn encode_p2wpkh(network: Network, program: &[u8; 20]) -> String {
    let hrp = Hrp::parse(network.hrp()).expect("static HRP");
    bech32::segwit::encode_v0(hrp, program).expect("witness program is correct length")
}

/// Encode a 32-byte P2WSH witness program as a bech32 address.
pub fn encode_p2wsh(network: Network, program: &[u8; 32]) -> String {
    let hrp = Hrp::parse(network.hrp()).expect("static HRP");
    bech32::segwit::encode_v0(hrp, program).expect("witness program is correct length")
}
