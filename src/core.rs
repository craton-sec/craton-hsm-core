// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Craton Software Company
//! Core HSM state — the central struct shared by C ABI, daemon, and admin CLI.

use std::sync::Arc;

use crate::audit::log::AuditLog;
use crate::config::{AlgorithmConfig, HsmConfig};
use crate::crypto::backend::CryptoBackend;
use crate::crypto::conditional_test::ConditionalSelfTest;
use crate::crypto::drbg::HmacDrbg;
use crate::crypto::metrics::MetricsCollector;
use crate::crypto::rate_limit::RateLimiter;
#[cfg(feature = "rustcrypto-backend")]
use crate::crypto::rustcrypto_backend::RustCryptoBackend;
use crate::error::{HsmError, HsmResult};
use crate::pkcs11_abi::constants::CKU_USER;
use crate::pkcs11_abi::types::{CK_SLOT_ID, CK_ULONG};
use crate::session::manager::SessionManager;
use crate::store::attributes::ObjectStore;
use crate::store::encrypted_store::EncryptedStore;
use crate::token::slot::SlotManager;
use zeroize::Zeroizing;

/// The global HSM state. Holds all managers needed for PKCS#11 operations.
pub struct HsmCore {
    pub(crate) slot_manager: SlotManager,
    pub(crate) session_manager: SessionManager,
    pub(crate) object_store: ObjectStore,
    pub(crate) audit_log: Arc<AuditLog>,
    pub(crate) crypto_backend: Arc<dyn CryptoBackend>,
    /// SP 800-90A HMAC_DRBG instance for FIPS-compliant random number generation.
    pub(crate) drbg: parking_lot::Mutex<HmacDrbg>,
    /// Algorithm policy configuration (FIPS approved mode, PQC enable, weak RSA, etc.).
    /// Stored at runtime so crypto operations can enforce policy checks.
    pub(crate) algorithm_config: AlgorithmConfig,
    /// Token serial number (configurable, 16-char space-padded).
    pub(crate) serial_number: [u8; 16],
    /// Per-instance HMAC key for authenticating serialized operation state blobs
    /// (C_GetOperationState / C_SetOperationState). Generated randomly at init
    /// time to prevent callers from tampering with saved state (e.g., swapping
    /// key handles or mechanisms).
    pub(crate) state_hmac_key: Zeroizing<[u8; 32]>,
    /// FIPS 140-3 conditional self-test tracker. Ensures each algorithm family
    /// passes a KAT before first use.
    pub(crate) conditional_self_test: ConditionalSelfTest,
    /// Lock-free metrics collector for operation observability.
    pub(crate) metrics: MetricsCollector,
    /// Per-session and global rate limiter for crypto operations.
    pub(crate) rate_limiter: RateLimiter,
    /// Whether token-object persistence is enabled (`[token] persist_objects`).
    /// Read by the ABI login path to decide whether to derive and install the
    /// EncryptedStore key from the user PIN.
    pub(crate) persist_objects: bool,
}

impl HsmCore {
    /// Build a 16-byte space-padded serial number from config string.
    fn make_serial(config: &HsmConfig) -> [u8; 16] {
        let mut serial = [b' '; 16];
        let s = config.token.serial_number.as_bytes();
        let len = s.len().min(16);
        serial[..len].copy_from_slice(&s[..len]);
        serial
    }

    /// Build the object store, enabling encrypted persistence when
    /// `[token] persist_objects = true`.
    ///
    /// When enabled, the encrypted redb database lives at
    /// `<storage_path>/objects.redb` and is guarded by an exclusive
    /// `<...>.lock` file (multi-process safety). The directory is created if
    /// absent. The per-object encryption key is *not* set here — it is derived
    /// from the user PIN and installed at `C_Login` time (see `C_Login` in the
    /// ABI layer). When disabled, returns a purely in-memory store, preserving
    /// the legacy default.
    fn build_object_store(config: &HsmConfig) -> Result<ObjectStore, crate::error::HsmError> {
        if !config.token.persist_objects {
            return Ok(ObjectStore::new());
        }

        let dir = &config.token.storage_path;
        std::fs::create_dir_all(dir).map_err(|e| {
            tracing::error!(
                "failed to create storage directory '{}' for object persistence: {}",
                dir.display(),
                e
            );
            crate::error::HsmError::GeneralError
        })?;

        let db_path = dir.join("objects.redb");
        let db_path_str = db_path.to_str().ok_or_else(|| {
            tracing::error!(
                "object store path '{}' is not valid UTF-8",
                db_path.display()
            );
            crate::error::HsmError::GeneralError
        })?;

        let store = EncryptedStore::new(Some(db_path_str))?;
        tracing::info!(
            "object persistence enabled — encrypted store at '{}'",
            db_path.display()
        );
        Ok(ObjectStore::with_persistence(store))
    }

    /// Select the crypto backend based on config + compiled features.
    ///
    /// The built-in RustCrypto backend is the default. External backends
    /// (e.g., the FIPS-validated aws-lc-rs backend in `craton_hsm-awslc`)
    /// can be injected via [`HsmCore::new_with_backend`].
    /// Resolve the crypto backend a given configuration selects, without
    /// building a core.
    ///
    /// Public because any embedder that runs the power-on self-tests must run
    /// them against the backend it is about to use — see
    /// [`crate::crypto::self_test::run_post_algorithms`]. Both `C_Initialize`
    /// and the daemon select once here and pass the same instance to
    /// [`HsmCore::new_with_backend`], so the tested and served implementations
    /// cannot diverge. Selection itself performs no cryptography.
    pub fn select_crypto_backend(config: &HsmConfig) -> Arc<dyn CryptoBackend> {
        let requested = config.algorithms.crypto_backend.as_str();

        match requested {
            #[cfg(feature = "awslc-backend")]
            "awslc" => return Arc::new(crate::crypto::awslc_backend::AwsLcBackend),

            #[cfg(not(feature = "awslc-backend"))]
            "awslc" => {
                tracing::warn!(
                    "Config requests 'awslc' backend but awslc-backend feature not compiled. \
                     Use HsmCore::new_with_backend() to inject it. \
                     Falling back to rustcrypto."
                );
            }

            #[cfg(feature = "rustcrypto-backend")]
            "rustcrypto" => return Arc::new(RustCryptoBackend),

            #[cfg(not(feature = "rustcrypto-backend"))]
            "rustcrypto" => {
                tracing::warn!(
                    "Config requests 'rustcrypto' backend but rustcrypto-backend feature not compiled; falling back"
                );
            }

            other => {
                tracing::warn!(
                    "Unknown crypto_backend '{}' in config; use HsmCore::new_with_backend() \
                     to inject enterprise backends (openssl, cng, pkcs11-passthrough)",
                    other
                );
            }
        }

        // Fallback: prefer awslc-backend if compiled, else rustcrypto
        #[cfg(feature = "awslc-backend")]
        {
            return Arc::new(crate::crypto::awslc_backend::AwsLcBackend);
        }

        #[cfg(all(feature = "rustcrypto-backend", not(feature = "awslc-backend")))]
        {
            Arc::new(RustCryptoBackend)
        }

        #[cfg(not(any(feature = "rustcrypto-backend", feature = "awslc-backend")))]
        {
            compile_error!(
                "No crypto backend available. Enable the `rustcrypto-backend` or \
                          `awslc-backend` feature, or inject a custom backend via \
                          HsmCore::new_with_backend()."
            );
        }
    }

    /// Create a new HsmCore from a loaded configuration.
    ///
    /// # Panics
    ///
    /// Panics if [`HsmCore::try_new`] fails: the HMAC_DRBG cannot be
    /// instantiated, or the object store or audit log cannot be opened (for
    /// example, another process holds the store's lock).
    pub fn new(config: &HsmConfig) -> Self {
        Self::try_new(config).unwrap_or_else(|e| panic!("HSM core initialization failed: {e:?}"))
    }

    /// Generate a random 32-byte key for HMAC-binding operation state blobs.
    fn generate_state_hmac_key() -> Zeroizing<[u8; 32]> {
        use rand::rngs::OsRng;
        use rand::RngCore;
        let mut key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *key);
        key
    }

    /// Load or create the persistent state HMAC key for operation states and audit chain.
    fn get_or_create_state_hmac_key(config: &HsmConfig) -> Zeroizing<[u8; 32]> {
        let key_path = config.token.storage_path.join("state_hmac.key");
        if key_path.is_file() {
            if let Ok(data) = std::fs::read(&key_path) {
                if data.len() == 32 {
                    let mut key = [0u8; 32];
                    key.copy_from_slice(&data);
                    return Zeroizing::new(key);
                }
            }
        }

        let key = Self::generate_state_hmac_key();
        if std::fs::create_dir_all(&config.token.storage_path).is_ok()
            && std::fs::write(&key_path, *key).is_ok()
        {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
            }
            #[cfg(windows)]
            {
                let _ = crate::platform_acl::restrict_file_to_owner(&key_path);
            }
        }
        key
    }

    /// Fallible constructor — returns an error if the HMAC_DRBG cannot be
    /// seeded (e.g., OS entropy source unavailable).
    pub fn try_new(config: &HsmConfig) -> Result<Self, crate::error::HsmError> {
        let drbg = HmacDrbg::new().map_err(|_| crate::error::HsmError::GeneralError)?;
        let state_hmac_key = Self::get_or_create_state_hmac_key(config);
        let audit_chain_key = crate::audit::log::derive_audit_chain_key(&state_hmac_key);
        let audit_log = if config.audit.enabled {
            AuditLog::new_with_path_and_key(config.audit.log_path.clone(), audit_chain_key)?
        } else {
            AuditLog::new_with_key(audit_chain_key)
        };
        let audit_log = Arc::new(audit_log);
        audit_log.register_global_logger();

        Ok(Self {
            slot_manager: SlotManager::new_with_config(config),
            session_manager: SessionManager::new(),
            object_store: Self::build_object_store(config)?,
            audit_log,
            crypto_backend: Self::select_crypto_backend(config),
            drbg: parking_lot::Mutex::new(drbg),
            algorithm_config: config.algorithms.clone(),
            serial_number: Self::make_serial(config),
            state_hmac_key,
            conditional_self_test: ConditionalSelfTest::new(),
            metrics: MetricsCollector::new(true),
            rate_limiter: RateLimiter::new(&crate::crypto::rate_limit::RateLimitConfig::default()),
            persist_objects: config.token.persist_objects,
        })
    }

    /// Create a new HsmCore with an externally-provided crypto backend.
    ///
    /// Use this to inject the FIPS-validated `AwsLcBackend` from
    /// the `craton_hsm-awslc` crate (enterprise), or any custom backend.
    ///
    /// # Panics
    ///
    /// Panics if [`HsmCore::try_new_with_backend`] fails: the HMAC_DRBG
    /// cannot be instantiated, or the object store or audit log cannot be
    /// opened (for example, another process holds the store's lock).
    pub fn new_with_backend(config: &HsmConfig, backend: Arc<dyn CryptoBackend>) -> Self {
        Self::try_new_with_backend(config, backend)
            .unwrap_or_else(|e| panic!("HSM core initialization failed: {e:?}"))
    }

    /// Fallible constructor with an externally-provided crypto backend.
    pub fn try_new_with_backend(
        config: &HsmConfig,
        backend: Arc<dyn CryptoBackend>,
    ) -> Result<Self, crate::error::HsmError> {
        let drbg = HmacDrbg::new().map_err(|_| crate::error::HsmError::GeneralError)?;
        let state_hmac_key = Self::get_or_create_state_hmac_key(config);
        let audit_chain_key = crate::audit::log::derive_audit_chain_key(&state_hmac_key);
        let audit_log = if config.audit.enabled {
            AuditLog::new_with_path_and_key(config.audit.log_path.clone(), audit_chain_key)?
        } else {
            AuditLog::new_with_key(audit_chain_key)
        };
        let audit_log = Arc::new(audit_log);
        audit_log.register_global_logger();

        Ok(Self {
            slot_manager: SlotManager::new_with_config(config),
            session_manager: SessionManager::new(),
            object_store: Self::build_object_store(config)?,
            audit_log,
            crypto_backend: backend,
            drbg: parking_lot::Mutex::new(drbg),
            algorithm_config: config.algorithms.clone(),
            serial_number: Self::make_serial(config),
            state_hmac_key,
            conditional_self_test: ConditionalSelfTest::new(),
            metrics: MetricsCollector::new(true),
            rate_limiter: RateLimiter::new(&crate::crypto::rate_limit::RateLimitConfig::default()),
            persist_objects: config.token.persist_objects,
        })
    }

    /// Create with default configuration.
    ///
    /// Returns an error if the config file is present but malformed, or if
    /// any security parameter fails validation.
    pub fn new_default() -> Result<Self, crate::error::HsmError> {
        let config = HsmConfig::load()?;
        Self::try_new(&config)
    }

    // ========================================================================
    // Public accessors for external workspace crates (daemon, admin CLI).
    // Internal code (pkcs11_abi) uses pub(crate) field access directly.
    // ========================================================================

    /// Returns a reference to the slot manager.
    pub fn slot_manager(&self) -> &SlotManager {
        &self.slot_manager
    }

    /// Returns a reference to the session manager.
    pub fn session_manager(&self) -> &SessionManager {
        &self.session_manager
    }

    /// Returns a reference to the object store.
    pub fn object_store(&self) -> &ObjectStore {
        &self.object_store
    }

    /// Returns a reference to the audit log.
    pub fn audit_log(&self) -> &Arc<AuditLog> {
        &self.audit_log
    }

    /// Returns a reference to the active crypto backend.
    pub fn crypto_backend(&self) -> &Arc<dyn CryptoBackend> {
        &self.crypto_backend
    }

    /// Returns a reference to the algorithm configuration.
    pub fn algorithm_config(&self) -> &AlgorithmConfig {
        &self.algorithm_config
    }

    /// Returns a reference to the HMAC_DRBG instance (SP 800-90A).
    pub fn drbg(&self) -> &parking_lot::Mutex<HmacDrbg> {
        &self.drbg
    }

    /// Returns a reference to the metrics collector.
    pub fn metrics(&self) -> &MetricsCollector {
        &self.metrics
    }

    /// Whether the SP 800-90B entropy source health monitor has tripped.
    ///
    /// Returns `true` if either continuous health test (repetition count or
    /// adaptive proportion) has failed, or if the startup test failed. Once
    /// set, this stays set for the process lifetime — callers that observe a
    /// `true` here MUST refuse to perform crypto operations and return
    /// `CKR_DEVICE_ERROR` / `CKR_GENERAL_ERROR` to the PKCS#11 client.
    pub fn entropy_health_error_state(&self) -> bool {
        crate::crypto::entropy_health::global_is_error_state()
    }

    // ========================================================================
    // Token lifecycle shared by C_InitToken/C_InitPIN/C_Login/C_Logout, the
    // daemon and the admin CLI, so every front end wipes and unlocks alike.
    // ========================================================================

    /// Initialize (or re-initialize) a token: check the SO PIN, then close the
    /// slot's sessions, destroy every object (memory and disk) and drop the
    /// object-encryption key and per-key crypto state.
    pub fn init_token(
        &self,
        slot_id: CK_SLOT_ID,
        so_pin: &[u8],
        label: &[u8; 32],
    ) -> HsmResult<()> {
        let token = self.slot_manager.get_token(slot_id)?;
        // Checks the SO PIN before touching anything: a rejected call must
        // not close sessions or destroy objects.
        token.init_token(so_pin, label)?;
        self.session_manager.close_all_sessions(slot_id, &token);
        self.object_store.clear(slot_id);
        self.object_store.clear_persist_key();
        crate::crypto::encrypt::force_reset_all_counters();
        crate::crypto::sign::clear_for_slot(slot_id as u64);
        Ok(())
    }

    /// Set the user PIN as the SO. Refused while persisted objects exist:
    /// their key is wrapped under the old user PIN, which the SO does not
    /// know, so a reset would make every one of them unreadable.
    pub fn init_pin(&self, slot_id: CK_SLOT_ID, pin: &[u8]) -> HsmResult<()> {
        let token = self.slot_manager.get_token(slot_id)?;
        // No race: creating token objects needs a user login, and the SO
        // login that init_pin requires excludes one.
        if token.has_object_master_key() && self.object_store.has_persisted_objects()? {
            tracing::error!(
                "user PIN reset refused: persisted objects would become unreadable; \
                 re-initialize the token to discard them"
            );
            return Err(HsmError::PersistedObjectsExist);
        }
        token.init_pin(pin)
    }

    /// Log in to a token and move every session on its slot to that state.
    /// A user login with object persistence on also unlocks and loads the
    /// persisted objects.
    pub fn login(&self, slot_id: CK_SLOT_ID, user_type: CK_ULONG, pin: &[u8]) -> HsmResult<()> {
        let token = self.slot_manager.get_token(slot_id)?;
        token.login(user_type, pin)?;
        if let Err(e) = self.session_manager.login_all(slot_id, user_type) {
            // login_all rolled its sessions back; keep the token in step.
            let _ = token.logout();
            return Err(e);
        }
        if self.persist_objects && user_type == CKU_USER {
            if let Err(e) = self.unlock_object_store(slot_id, pin) {
                // The login itself stands; token objects simply stay locked.
                tracing::error!("persisted objects unavailable after login: {:?}", e);
            }
        }
        Ok(())
    }

    /// Unwrap the object master key with the user PIN, install it and load
    /// the persisted objects. Returns how many objects were loaded.
    pub fn unlock_object_store(&self, slot_id: CK_SLOT_ID, user_pin: &[u8]) -> HsmResult<usize> {
        let token = self.slot_manager.get_token(slot_id)?;
        let omk = token
            .unwrap_object_key(user_pin)
            .ok_or(HsmError::UserPinNotInitialized)?;
        self.object_store.set_persist_key(*omk);
        self.object_store.load_from_store()
    }

    /// Log out of a token: reset every session on the slot and drop the
    /// object-encryption key so it does not outlive the login.
    pub fn logout(&self, slot_id: CK_SLOT_ID) -> HsmResult<()> {
        let token = self.slot_manager.get_token(slot_id)?;
        token.logout()?;
        self.session_manager.cancel_sessions_for_slot(slot_id);
        self.object_store.clear_persist_key();
        Ok(())
    }

    /// PKCS#11 §5.6.2: destroy the session objects of every closed session.
    /// Every front end calls this after closing sessions.
    pub fn destroy_closed_session_objects(&self) {
        self.object_store
            .destroy_session_objects(|h| !self.session_manager.is_open(h));
    }
}
