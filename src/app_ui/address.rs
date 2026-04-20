use alloc::format;

use ledger_device_sdk::include_gif;
use ledger_device_sdk::io::Comm;
use ledger_device_sdk::nbgl::{NbglAddressReview, NbglGlyph};

use crate::fistbump::Network;
use crate::AppSW;

pub fn ui_display_address(comm: &mut Comm, network: Network, address: &str) -> Result<bool, AppSW> {
    #[cfg(target_os = "apex_p")]
    const ICON: NbglGlyph = NbglGlyph::from_include(include_gif!("glyphs/fistbump_48x48.png", NBGL));
    #[cfg(any(target_os = "stax", target_os = "flex"))]
    const ICON: NbglGlyph = NbglGlyph::from_include(include_gif!("glyphs/fistbump_64x64.gif", NBGL));
    #[cfg(any(target_os = "nanosplus", target_os = "nanox"))]
    const ICON: NbglGlyph = NbglGlyph::from_include(include_gif!("icons/fistbump_14x14.gif", NBGL));

    let title = match network {
        Network::Mainnet => format!("Verify Fistbump address"),
        Network::Testnet => format!("Verify Fistbump testnet address"),
        Network::Regtest => format!("Verify Fistbump regtest address"),
        Network::Simnet => format!("Verify Fistbump simnet address"),
    };

    Ok(NbglAddressReview::new()
        .glyph(&ICON)
        .review_title(&title)
        .show(comm, address))
}
