//! Ledger Exchange (atomic swap) integration — v0.1 stub.
//!
//! When the Exchange app calls our app via `os_lib_call`, we land in `swap_main`.
//! For v0.1 we don't support being driven by Exchange yet — just return without
//! doing anything so the host falls back to normal flow / surfaces the failure.
//!
//! TODO: implement `SwapCheckAddress` (re-derive our bech32 from the BIP-32 path
//! and compare), `SwapGetPrintableAmount` (format bumps as `X.YYYYYY FBC`), and
//! `SwapSignTransaction` (forward to `normal_main` with `swap_params=Some(...)`).

pub fn swap_main(_arg0: u32) {
    // no-op for v0.1
}
