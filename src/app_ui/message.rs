//! Stax review screen for SIGN_MESSAGE.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use ledger_device_sdk::include_gif;
use ledger_device_sdk::io::Comm;
use ledger_device_sdk::nbgl::{Field, NbglGlyph, NbglReview};

use crate::fistbump::{address as fb_address, bech32_encode, blake2b, Network};
use crate::utils::{get_pubkey_from_path, Bip32Path};
use crate::AppSW;

/// Show the message + signer address, wait on "Hold to sign". Returns
/// `true` on approval.
///
/// `message` is displayed verbatim; it's expected to be UTF-8 text. If
/// it's binary or longer than what fits, we fall back to showing its
/// BLAKE2b-256 hash — the user at least gets a stable fingerprint for
/// the thing they're being asked to sign.
pub fn ui_display_message(
    comm: &mut Comm,
    path: &Bip32Path,
    message: &[u8],
) -> Result<bool, AppSW> {
    #[cfg(target_os = "apex_p")]
    const ICON: NbglGlyph =
        NbglGlyph::from_include(include_gif!("glyphs/fistbump_48x48.png", NBGL));
    #[cfg(any(target_os = "stax", target_os = "flex"))]
    const ICON: NbglGlyph =
        NbglGlyph::from_include(include_gif!("glyphs/fistbump_64x64.gif", NBGL));
    #[cfg(any(target_os = "nanosplus", target_os = "nanox"))]
    const ICON: NbglGlyph = NbglGlyph::from_include(include_gif!("icons/fistbump_14x14.gif", NBGL));

    let network = match path.as_ref().get(1).copied() {
        Some(0x80000001) => Network::Testnet,
        _ => Network::Mainnet,
    };

    let pubkey_uncomp = get_pubkey_from_path(path)?;
    let compressed = fb_address::compress_pubkey(&pubkey_uncomp);
    let pubkey_hash = blake2b::blake2b_160(&compressed);
    let signer_addr = bech32_encode::encode_p2wpkh(network, &pubkey_hash);

    let message_display = match core::str::from_utf8(message) {
        Ok(s) if s.chars().all(|c| !c.is_control() || c == '\n' || c == '\t') => {
            truncate(s, 512)
        }
        _ => format!(
            "[binary, blake2b-256: {}]",
            hex_string(&blake2b::blake2b_256(message))
        ),
    };

    let owned: Vec<(String, String)> = alloc::vec![
        (String::from("Signer"), signer_addr),
        (String::from("Message"), message_display),
    ];
    let fields: Vec<Field> = owned
        .iter()
        .map(|(n, v)| Field {
            name: n.as_str(),
            value: v.as_str(),
        })
        .collect();

    let review = NbglReview::new()
        .titles("Review message", "", "Sign message")
        .glyph(&ICON);
    Ok(review.show(comm, &fields))
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        String::from(s)
    } else {
        let mut out = String::from(&s[..max.saturating_sub(1).min(s.len())]);
        out.push('…');
        out
    }
}

fn hex_string(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
