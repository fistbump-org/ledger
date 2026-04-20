//! GET_PUBLIC_KEY APDU handler.
//!
//! Derives a secp256k1 key from a BIP-32 path, returns the compressed pubkey
//! plus chain code plus the corresponding Fistbump bech32 address.
//! If `display=true`, shows the address on-device for the user to confirm.

use crate::app_ui::address::ui_display_address;
use crate::fistbump::{address as fb_address, Network};
use crate::utils::{get_pubkey_from_path, Bip32Path};
use crate::AppSW;
use ledger_device_sdk::ecc::{Secp256k1, SeedDerive};
use ledger_device_sdk::io::{Command, CommandResponse};

pub fn handler_get_public_key(
    command: Command<'_>,
    display: bool,
) -> Result<CommandResponse<'_>, AppSW> {
    let data = command.get_data();
    let path: Bip32Path = data.try_into()?;

    let uncompressed = get_pubkey_from_path(&path)?;
    let (_, chaincode) = Secp256k1::derive_from(path.as_ref());
    let chaincode = chaincode.unwrap();

    let compressed = fb_address::compress_pubkey(&uncompressed);
    let network = network_for_path(&path);
    let address = fb_address::p2wpkh_address(network, &uncompressed);

    let comm = command.into_comm();
    if display && !ui_display_address(comm, network, &address)? {
        return Err(AppSW::Deny);
    }

    let mut response = comm.begin_response();
    response.append(&[compressed.len() as u8])?;
    response.append(&compressed)?;
    response.append(&[chaincode.value.len() as u8])?;
    response.append(&chaincode.value)?;
    let addr_bytes = address.as_bytes();
    response.append(&[addr_bytes.len() as u8])?;
    response.append(addr_bytes)?;
    Ok(response)
}

/// Pick the Fistbump network from the BIP-32 path's coin-type component.
///
/// `m/44'/14159'/...` → mainnet (`fb`). BIP-44 standard testnet `m/44'/1'/...`
/// → testnet (`ft`). Anything else defaults to mainnet for safety.
fn network_for_path(path: &Bip32Path) -> Network {
    match path.as_ref().get(1).copied() {
        Some(0x80000001) => Network::Testnet,
        _ => Network::Mainnet,
    }
}
