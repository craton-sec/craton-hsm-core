// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Craton Software Company
pub mod audit;
pub mod backup;
pub mod key;
pub mod pin;
pub mod token;

use craton_hsm::config::config::HsmConfig;
use craton_hsm::core::HsmCore;

/// Load and validate an HSM config from disk.
///
/// Errors if the file is missing, malformed, or fails validation.
pub fn load_config(path: &str) -> Result<HsmConfig, Box<dyn std::error::Error>> {
    let config = HsmConfig::load_from_path(path)?;
    config
        .validate()
        .map_err(|e| -> Box<dyn std::error::Error> { e.to_string().into() })?;
    Ok(config)
}

/// Load the token's persisted objects with the user PIN, as `C_Login` does.
/// Only the user PIN unwraps the object master key; without it every listing
/// is empty and anything written is lost when the CLI exits.
pub fn unlock_store(
    hsm: &HsmCore,
    config: &HsmConfig,
    user_pin: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    if !config.token.persist_objects {
        return Err(
            "[token] persist_objects is off, so the admin CLI cannot reach token objects.".into(),
        );
    }
    match hsm.unlock_object_store(0, user_pin) {
        Ok(_) => Ok(()),
        Err(craton_hsm::error::HsmError::UserPinNotInitialized) => {
            Err("Cannot unlock the object store: wrong User PIN or no User PIN set.".into())
        }
        Err(e) => Err(format!("Failed to load persisted objects: {:?}", e).into()),
    }
}

/// Prompt for the user PIN and unlock the object store with it.
pub fn prompt_unlock_store(
    hsm: &HsmCore,
    config: &HsmConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    let pin = zeroize::Zeroizing::new(rpassword::prompt_password(
        "Enter User PIN (unlocks the object store): ",
    )?);
    unlock_store(hsm, config, pin.as_bytes())
}
