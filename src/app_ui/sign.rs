//! Stax review screen for SIGN_TX.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use ledger_device_sdk::include_gif;
use ledger_device_sdk::io::Comm;
use ledger_device_sdk::nbgl::{Field, NbglGlyph, NbglReview};

use crate::fistbump::{
    bech32_encode,
    tx::{Address, Tx},
    Network,
};
use crate::AppSW;

/// 1 FBC = 1,000,000 bumps. Source: `fbd/Sources/Base/Amount.swift`.
const BUMPS_PER_FBC: u64 = 1_000_000;

pub fn ui_display_tx(
    comm: &mut Comm,
    network: Network,
    tx: &Tx,
    fee: u64,
    sighash_type: u8,
) -> Result<bool, AppSW> {
    #[cfg(target_os = "apex_p")]
    const ICON: NbglGlyph = NbglGlyph::from_include(include_gif!("glyphs/fistbump_48x48.png", NBGL));
    #[cfg(any(target_os = "stax", target_os = "flex"))]
    const ICON: NbglGlyph = NbglGlyph::from_include(include_gif!("glyphs/fistbump_64x64.gif", NBGL));
    #[cfg(any(target_os = "nanosplus", target_os = "nanox"))]
    const ICON: NbglGlyph = NbglGlyph::from_include(include_gif!("icons/fistbump_14x14.gif", NBGL));

    // Build owned strings first; the `Field` slice will borrow into them.
    let mut owned: Vec<(String, String)> = Vec::with_capacity(tx.outputs.len() * 2 + 2);
    for (i, out) in tx.outputs.iter().enumerate() {
        let addr_str = match &out.address {
            Address::P2WPKH(h) => bech32_encode::encode_p2wpkh(network, h),
            Address::P2WSH(h) => bech32_encode::encode_p2wsh(network, h),
        };
        let mut amount = format_fbc(out.value);
        if !out.covenant.is_none() {
            amount.push_str(&format!(" [covenant 0x{:02X}]", out.covenant.kind));
        }
        owned.push((format!("Output {} to", i + 1), addr_str));
        owned.push((format!("Output {} amount", i + 1), amount));
    }
    owned.push((String::from("Fee"), format_fbc(fee)));
    if sighash_type != 0x01 {
        owned.push((
            String::from("Sighash type"),
            format!("0x{:02X}", sighash_type),
        ));
    }

    let fields: Vec<Field> = owned
        .iter()
        .map(|(name, value)| Field {
            name: name.as_str(),
            value: value.as_str(),
        })
        .collect();

    let review = NbglReview::new()
        .titles("Review FBC transaction", "", "Sign FBC transaction")
        .glyph(&ICON);

    Ok(review.show(comm, &fields))
}

fn format_fbc(bumps: u64) -> String {
    let whole = bumps / BUMPS_PER_FBC;
    let frac = bumps % BUMPS_PER_FBC;
    if frac == 0 {
        return format!("{} FBC", whole);
    }
    let mut frac_str = format!("{:06}", frac);
    while frac_str.ends_with('0') {
        frac_str.pop();
    }
    format!("{}.{} FBC", whole, frac_str)
}
