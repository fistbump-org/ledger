# Fistbump Ledger app

Hardware-wallet app for [Fistbump](https://fistbump.org) (FBC). Lets a Ledger Stax / Flex / Nano S+ / Nano X derive Fistbump addresses and sign Fistbump transactions.

> ⚠️ **Status:** v0.1, pre-audit. Do **not** use with mainnet keys yet.

Forked from [LedgerHQ/app-boilerplate-rust](https://github.com/LedgerHQ/app-boilerplate-rust) (Apache-2.0).

## Devices

Stax (primary target), Flex, Nano S+, Nano X. Apex+ builds but is untested.

## What the app does (v0.1)

| INS    | Command        | Behavior                                                                                                                                                                                                  |
| ------ | -------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `0x03` | `GET_VERSION`  | Returns app version (major.minor.patch).                                                                                                                                                                  |
| `0x04` | `GET_APP_NAME` | Returns `app-fistbump`.                                                                                                                                                                                   |
| `0x05` | `GET_PUBKEY`   | Derives a secp256k1 pubkey from a BIP-32 path under `m/44'/14159'/...`, encodes as bech32 (`fb…` mainnet / `ft…` testnet). With `P1=1`, shows the address on-device for the user to confirm.              |
| `0x06` | `SIGN_TX`      | Streams a Fistbump witness tx in chunks (`P1`=chunk index, `P2`=more flag), displays recipient + amount + fee, and on approval returns a 65-byte signature: 64 B compact ECDSA r‖s + 1 B sighash type. |

CLA: `0xe0`. Status words live in `src/main.rs::AppSW`.

## Building (no Docker)

Native Rust + ARM toolchain — no Docker, no `ledger-app-builder`.

### Prerequisites

```sh
# Rust nightly is pinned in rust-toolchain.toml; rustup will install it on demand.
rustup show

# ARM bare-metal toolchain (macOS)
brew install --cask gcc-arm-embedded

# Ledger Cargo subcommand + sideload tool + emulator
cargo install --git https://github.com/LedgerHQ/cargo-ledger
pip install ledgerwallet speculos
```

### Build

```sh
cargo ledger build stax    # or: flex / nanox / nanosplus
```

Binary lands under `target/<device>/release/`.

## Testing

### Speculos emulator

```sh
speculos --apdu-port 9999 --api-port 5001 --model stax \
  target/stax/release/app-fistbump
```

### Ragger functional tests

```sh
pip install -r tests/requirements.txt
pytest tests/standalone --tb=short -v --device stax
```

## Installing on a real device

Unlock the device and stay on the dashboard (not inside an app):

```sh
ledgerctl install -f target/stax/release/app_stax.json
```

## Architecture

- `src/main.rs` — APDU dispatcher and app entry.
- `src/handlers/` — one file per APDU command.
- `src/app_ui/` — NBGL UI screens (menu, address confirm, tx review).
- `src/swap.rs` — Ledger Exchange integration (kept from boilerplate, wiring deferred).

## Spec / signing

The app mirrors `fbd` byte-for-byte:

- Curve: **secp256k1**, compressed public keys (33 B).
- BIP-32 path: `m/44'/14159'/account'/change/index`. SLIP-44 coin type **14159** is hardcoded in `fbd/Sources/Wallet/WalletAddresses.swift`; upstream registration PR pending.
- Address: bech32 with HRPs `fb` / `ft` / `fr` / `fs`, witness version 0, P2WPKH = `BLAKE2b-160(compressed_pubkey)`.
- Sighash: BIP-143-style preimage, hashed with **BLAKE2b-256** (not SHA256d). Sighash types: `ALL`, `NONE`, `SINGLE`, `SINGLEREVERSE` (Fistbump-specific), with `NOINPUT` and `ANYONECANPAY` flags.
- Signature: 64-byte compact r‖s, low-S normalized, 1-byte sighash type appended.
- Outputs carry a `covenant` field (name auctions). v0.1 displays a warning for any non-`.none` covenant.

Authoritative source: `fbd/Sources/Script/SigHash.swift`, `fbd/Sources/Protocol/Transaction.swift`.

## License

Apache-2.0 — see `LICENSE.md`. Original boilerplate © Ledger SAS; Fistbump-specific work © Fistbump contributors.
