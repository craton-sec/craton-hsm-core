// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Craton Software Company
//! Setup shared by every fuzz target: a private storage directory, an
//! initialized token and a user PIN that passes the length policy, so the
//! harnesses reach the sign, encrypt and attribute paths instead of failing
//! at login.
#![allow(dead_code)]

use std::sync::Once;

use craton_hsm::pkcs11_abi::constants::*;
use craton_hsm::pkcs11_abi::functions;
use craton_hsm::pkcs11_abi::types::*;

pub const SO_PIN: &[u8] = b"fuzz-so-pin-1234";
pub const USER_PIN: &[u8] = b"fuzz-user-pin-1234";

static INIT: Once = Once::new();

/// Initialize the library once per process against a throw-away storage
/// directory, never the real one, then initialize the token and user PIN.
pub fn ensure_init() {
    INIT.call_once(|| {
        let dir = std::env::temp_dir().join(format!("craton-hsm-fuzz-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("fuzz storage dir");
        let path = |name: &str| dir.join(name).to_string_lossy().replace('\\', "/");
        let iterations = if cfg!(debug_assertions) { 1 } else { 100_000 };
        let config = format!(
            "[token]\nstorage_path = '{}'\n\n[security]\npbkdf2_iterations = {iterations}\n\n\
             [audit]\nlog_path = '{}'\n",
            path("store"),
            path("audit.jsonl"),
        );
        let config_path = dir.join("craton_hsm.toml");
        std::fs::write(&config_path, config).expect("fuzz config");
        // The loader refuses a config others can write.
        craton_hsm::store::encrypted_store::set_restrictive_permissions(&config_path)
            .expect("fuzz config permissions");
        std::env::set_var("CRATON_HSM_CONFIG", &config_path);
        std::env::set_var("CRATON_HSM_INTEGRITY_BYPASS", "unsafe-dev-only");

        let rv = functions::C_Initialize(std::ptr::null_mut());
        assert!(rv == CKR_OK || rv == CKR_CRYPTOKI_ALREADY_INITIALIZED);
        init_token();
    });
}

/// (Re-)initialize token 0 with [`SO_PIN`] and set [`USER_PIN`].
pub fn init_token() {
    let mut label = [b' '; 32];
    label[..4].copy_from_slice(b"fuzz");
    let rv = functions::C_InitToken(0, ptr(SO_PIN), SO_PIN.len() as CK_ULONG, label.as_mut_ptr());
    assert_eq!(rv, CKR_OK, "fuzz setup: C_InitToken");
    let mut session: CK_SESSION_HANDLE = 0;
    let rv = functions::C_OpenSession(
        0,
        CKF_SERIAL_SESSION | CKF_RW_SESSION,
        std::ptr::null_mut(),
        None,
        &mut session,
    );
    assert_eq!(rv, CKR_OK, "fuzz setup: C_OpenSession");
    assert_eq!(
        functions::C_Login(session, CKU_SO, ptr(SO_PIN), SO_PIN.len() as CK_ULONG),
        CKR_OK,
        "fuzz setup: SO login"
    );
    assert_eq!(
        functions::C_InitPIN(session, ptr(USER_PIN), USER_PIN.len() as CK_ULONG),
        CKR_OK,
        "fuzz setup: C_InitPIN"
    );
    let _ = functions::C_Logout(session);
    let _ = functions::C_CloseSession(session);
}

/// Log `session` in as the user with [`USER_PIN`].
pub fn login_user(session: CK_SESSION_HANDLE) -> CK_RV {
    functions::C_Login(session, CKU_USER, ptr(USER_PIN), USER_PIN.len() as CK_ULONG)
}

fn ptr(pin: &[u8]) -> *mut u8 {
    pin.as_ptr() as *mut u8
}

/// Feed a fuzz-chosen user PIN to `C_Login` when the library rejects it
/// before checking it (null pointer, length outside the default 8..=64
/// policy), then log in with [`USER_PIN`]. A well-formed wrong PIN would only
/// reach the hash compare and start the login backoff, which would lock every
/// later input out of the logged-in paths, so it is not sent.
pub fn login_fuzzed(session: CK_SESSION_HANDLE, pin: *mut u8, pin_len: CK_ULONG) -> CK_RV {
    if pin.is_null() || !(8..=64).contains(&pin_len) {
        let _ = functions::C_Login(session, CKU_USER, pin, pin_len);
    }
    login_user(session)
}

/// At these lengths the library reads a mechanism parameter as a struct that
/// holds pointers, so raw fuzz bytes there are dereferenced as addresses: a
/// harness crash that looks like a library bug. Trim one byte off instead.
pub fn no_pointer_struct(params: &[u8]) -> &[u8] {
    use std::mem::size_of;
    let pointer_structs = [
        size_of::<CK_ECDH1_DERIVE_PARAMS>(),
        size_of::<CK_GCM_PARAMS>(),
        size_of::<CK_GCM_PARAMS_V240>(),
        size_of::<CK_RSA_PKCS_OAEP_PARAMS>(),
        size_of::<CK_SIGN_ADDITIONAL_CONTEXT>(),
    ];
    if pointer_structs.contains(&params.len()) {
        &params[..params.len() - 1]
    } else {
        params
    }
}
