/*****************************************************************************
 *   Ledger App Boilerplate Rust.
 *   (c) 2023 Ledger SAS.
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 *****************************************************************************/

#![no_std]
#![no_main]

mod fistbump;
mod utils;
mod app_ui {
    pub mod address;
    pub mod menu;
    pub mod message;
    pub mod sign;
}
mod handlers {
    pub mod get_public_key;
    pub mod get_version;
    pub mod sign_message;
    pub mod sign_tx;
}

mod swap;

use app_ui::menu::ui_menu_main;
use handlers::{
    get_public_key::handler_get_public_key,
    get_version::handler_get_version,
    sign_message::handler_sign_message,
    sign_tx::{
        handler_sign_add_input, handler_sign_add_output, handler_sign_begin,
        handler_sign_input, handler_sign_review, TxContext,
    },
};
use ledger_device_sdk::io::{self, init_comm, ApduHeader, Comm, Command, Reply, StatusWords};
use ledger_device_sdk::libcall::swap::CreateTxParams;

ledger_device_sdk::set_panic!(ledger_device_sdk::exiting_panic);

// Required for using String, Vec, format!...
extern crate alloc;

use ledger_device_sdk::nbgl::{NbglReviewStatus, StatusType};

ledger_device_sdk::define_comm!(COMM);

// SIGN_TX sub-op P1 selectors. Reusing INS=0x06 as a command group and
// dispatching via P1 keeps the wire format simple and backwards-familiar.
const P1_SIGN_BEGIN: u8 = 0x00; //            payload: tx_version||n_in||n_out||locktime
const P1_SIGN_ADD_INPUT: u8 = 0x01; //        payload: prevout||seq||value||sighash||path||kind
const P1_SIGN_ADD_OUTPUT: u8 = 0x02; //       payload: output bytes (chunked, P2 = MORE/LAST)
const P1_SIGN_REVIEW: u8 = 0x03; //           payload: empty
const P1_SIGN_INPUT: u8 = 0x04; //            payload: input_index(4 BE)

// P2 for ADD_OUTPUT chunking.
const P2_LAST: u8 = 0x00;
const P2_MORE: u8 = 0x80;

// Application status words.
#[repr(u16)]
#[derive(Clone, Copy, PartialEq)]
pub enum AppSW {
    Deny = 0x6985,
    WrongP1P2 = 0x6A86,
    WrongState = 0x6B00,
    InsNotSupported = 0x6D00,
    ClaNotSupported = 0x6E00,
    CommError = 0x6F00,
    TxDisplayFail = 0xB001,
    AddrDisplayFail = 0xB002,
    TxWrongLength = 0xB004,
    TxParsingFail = 0xB005,
    TxHashFail = 0xB006,
    TxSignFail = 0xB008,
    KeyDeriveFail = 0xB009,
    VersionParsingFail = 0xB00A,
    WrongApduLength = StatusWords::BadLen as u16,
    SwapFail = 0xC000,
    Ok = 0x9000,
}

impl From<AppSW> for Reply {
    fn from(sw: AppSW) -> Reply {
        Reply(sw as u16)
    }
}

impl From<io::CommError> for AppSW {
    fn from(_e: io::CommError) -> Self {
        AppSW::CommError
    }
}

/// Possible input commands received through APDUs.
#[derive(Debug)]
pub enum Instruction {
    GetVersion,
    GetAppName,
    GetPubkey { display: bool },
    SignBegin,
    SignAddInput,
    SignAddOutput { more: bool },
    SignReview,
    SignInput,
    SignMessage,
}

impl TryFrom<ApduHeader> for Instruction {
    type Error = AppSW;

    /// Parse INS/P1/P2 into an [`Instruction`]. CLA is filtered separately
    /// by `Comm::set_expected_cla(0xe0)` in `normal_main`.
    fn try_from(value: ApduHeader) -> Result<Self, Self::Error> {
        match (value.ins, value.p1, value.p2) {
            (3, 0, 0) => Ok(Instruction::GetVersion),
            (4, 0, 0) => Ok(Instruction::GetAppName),
            (5, 0 | 1, 0) => Ok(Instruction::GetPubkey {
                display: value.p1 != 0,
            }),
            (6, P1_SIGN_BEGIN, 0) => Ok(Instruction::SignBegin),
            (6, P1_SIGN_ADD_INPUT, 0) => Ok(Instruction::SignAddInput),
            (6, P1_SIGN_ADD_OUTPUT, P2_LAST) => Ok(Instruction::SignAddOutput { more: false }),
            (6, P1_SIGN_ADD_OUTPUT, P2_MORE) => Ok(Instruction::SignAddOutput { more: true }),
            (6, P1_SIGN_REVIEW, 0) => Ok(Instruction::SignReview),
            (6, P1_SIGN_INPUT, 0) => Ok(Instruction::SignInput),
            (7, 0, 0) => Ok(Instruction::SignMessage),
            (3..=7, _, _) => Err(AppSW::WrongP1P2),
            (_, _, _) => Err(AppSW::InsNotSupported),
        }
    }
}

fn show_status_and_home_if_needed(
    comm: &mut Comm,
    ins: &Instruction,
    tx_ctx: &mut TxContext,
    status: &AppSW,
) {
    if tx_ctx.swap_params.is_some() {
        return;
    }
    let success = *status == AppSW::Ok;
    match (ins, status) {
        (Instruction::GetPubkey { display: true }, AppSW::Deny | AppSW::Ok) => {
            // Address-verify success screen (3s auto-dismiss) then home.
            NbglReviewStatus::new()
                .status_type(StatusType::Address)
                .show(comm, success);
            tx_ctx.home.show_and_return();
        }
        (Instruction::SignReview, AppSW::Deny | AppSW::Ok) if tx_ctx.finished() => {
            // Tx review done (user approved or rejected). Go straight to
            // home without the NbglReviewStatus success screen: on BLE its
            // sync wait can fail to auto-dismiss and block the next APDU.
            // The wallet shows its own success UI once broadcast completes.
            tx_ctx.home.show_and_return();
        }
        (Instruction::SignMessage, AppSW::Deny | AppSW::Ok) => {
            // Same reason as the SignReview branch above.
            tx_ctx.home.show_and_return();
        }
        _ => {}
    }
}

// --8<-- [start:sample_main]
#[no_mangle]
extern "C" fn sample_main(arg0: u32) {
    if arg0 != 0 {
        // We have been started by the Exchange application through the os_lib_call API
        // We need to answer the command instead of starting the normal app main loop
        swap::swap_main(arg0);
    } else {
        // Normal app mode, start the main loop listening for APDU commands
        normal_main(None);
    }
}
// --8<-- [end:sample_main]

/// Main application entry point.
///
/// Handles both standard execution (user opens app) and library mode execution
/// (Exchange app calls this app for swap).
///
/// # Arguments
///
/// * `swap_params` - Optional swap parameters. If present, the app runs in "swap mode":
///   - UI is bypassed (no main menu, no transaction review)
///   - Transaction is validated against swap params
///   - Returns `true` if signed successfully, `false` otherwise
pub fn normal_main(swap_params: Option<&CreateTxParams>) -> bool {
    // Create the communication manager, and configure it to accept only APDU from the 0xe0 class.
    // If any APDU with a wrong class value is received, comm will respond automatically with
    // BadCla status word.
    let comm = init_comm(&COMM);
    comm.set_expected_cla(0xe0);

    let mut tx_ctx = if let Some(params) = swap_params {
        TxContext::new_with_swap(params)
    } else {
        TxContext::new()
    };

    if swap_params.is_none() {
        tx_ctx.home = ui_menu_main(comm);
        tx_ctx.home.show_and_return();
    }

    loop {
        let command = comm.next_command();
        let decoded = command.decode::<Instruction>();
        let Ok(ins) = decoded else {
            let _ = comm.send(&[], decoded.unwrap_err());
            continue;
        };

        let _status = match handle_apdu(command, &ins, &mut tx_ctx) {
            Ok(reply) => {
                let _ = reply.send(AppSW::Ok);
                AppSW::Ok
            }
            Err(sw) => {
                let _ = comm.send(&[], sw);
                sw
            }
        };
        show_status_and_home_if_needed(comm, &ins, &mut tx_ctx, &_status);

        // In swap mode, exit after transaction is finished (signed or rejected)
        if tx_ctx.swap_params.is_some() && tx_ctx.finished() {
            return _status == AppSW::Ok;
        }
    }
}

fn handle_apdu<'a>(
    command: Command<'a>,
    ins: &Instruction,
    ctx: &mut TxContext,
) -> Result<io::CommandResponse<'a>, AppSW> {
    match ins {
        Instruction::GetAppName => {
            let mut response = command.into_response();
            response.append(env!("CARGO_PKG_NAME").as_bytes())?;
            Ok(response)
        }
        Instruction::GetVersion => handler_get_version(command),
        Instruction::GetPubkey { display } => handler_get_public_key(command, *display),
        Instruction::SignBegin => handler_sign_begin(command, ctx),
        Instruction::SignAddInput => handler_sign_add_input(command, ctx),
        Instruction::SignAddOutput { more } => handler_sign_add_output(command, *more, ctx),
        Instruction::SignReview => handler_sign_review(command, ctx),
        Instruction::SignInput => handler_sign_input(command, ctx),
        Instruction::SignMessage => handler_sign_message(command, ctx),
    }
}
