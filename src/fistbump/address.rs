//! P2WPKH address derivation: secp256k1 pubkey → BLAKE2b-160 → bech32.

use alloc::string::String;

use super::{bech32_encode, blake2b, Network};

/// Compress a 65-byte uncompressed secp256k1 pubkey to 33 bytes.
///
/// Input layout:  `0x04 || X (32) || Y (32)`
/// Output layout: `0x02 (Y even) | 0x03 (Y odd) || X (32)`
pub fn compress_pubkey(uncompressed: &[u8; 65]) -> [u8; 33] {
    debug_assert_eq!(uncompressed[0], 0x04, "expected uncompressed pubkey marker");
    let mut out = [0u8; 33];
    out[0] = if uncompressed[64] & 1 == 0 { 0x02 } else { 0x03 };
    out[1..].copy_from_slice(&uncompressed[1..33]);
    out
}

/// P2WPKH witness program = BLAKE2b-160 of the compressed pubkey.
pub fn witness_program(compressed_pubkey: &[u8; 33]) -> [u8; 20] {
    blake2b::blake2b_160(compressed_pubkey)
}

/// Full Fistbump P2WPKH bech32 address from an uncompressed secp256k1 pubkey.
pub fn p2wpkh_address(network: Network, uncompressed_pubkey: &[u8; 65]) -> String {
    let compressed = compress_pubkey(uncompressed_pubkey);
    let program = witness_program(&compressed);
    bech32_encode::encode_p2wpkh(network, &program)
}
