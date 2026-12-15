// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Craton Software Company
use crate::error::{HsmError, HsmResult};
use aes::cipher::consts::U16;
use aes::cipher::{BlockCipher, BlockDecrypt, BlockEncrypt, BlockSizeUser, KeyInit};
use aes_kw::Kek;
use zeroize::Zeroize;

/// AES Key Wrap: RFC 3394 (`CKM_AES_KEY_WRAP`) or, with `padded`, RFC 5649
/// (`CKM_AES_KEY_WRAP_KWP`), which also takes keys that are not a multiple
/// of 8 bytes.
///
/// If `fips_mode` is true, AES-128 (16-byte) wrapping keys are rejected
/// per FIPS 140-3 requirements (minimum 192-bit for key wrapping).
pub fn aes_key_wrap(
    wrapping_key: &[u8],
    key_to_wrap: &[u8],
    fips_mode: bool,
    padded: bool,
) -> HsmResult<Vec<u8>> {
    let len_ok = if padded {
        !key_to_wrap.is_empty()
    } else {
        key_to_wrap.len() % 8 == 0 && key_to_wrap.len() >= 16
    };
    if !len_ok {
        return Err(HsmError::DataLenRange);
    }
    check_fips(wrapping_key, fips_mode)?;
    match wrapping_key.len() {
        16 => wrap_with::<aes::Aes128>(wrapping_key, key_to_wrap, padded),
        24 => wrap_with::<aes::Aes192>(wrapping_key, key_to_wrap, padded),
        32 => wrap_with::<aes::Aes256>(wrapping_key, key_to_wrap, padded),
        _ => Err(HsmError::KeySizeRange),
    }
}

/// AES Key Unwrap, the inverse of [`aes_key_wrap`] with the same `padded`.
///
/// If `fips_mode` is true, AES-128 (16-byte) wrapping keys are rejected
/// per FIPS 140-3 requirements (minimum 192-bit for key wrapping).
pub fn aes_key_unwrap(
    wrapping_key: &[u8],
    wrapped_key: &[u8],
    fips_mode: bool,
    padded: bool,
) -> HsmResult<Vec<u8>> {
    let min = if padded { 16 } else { 24 };
    if wrapped_key.len() % 8 != 0 || wrapped_key.len() < min {
        return Err(HsmError::DataLenRange);
    }
    check_fips(wrapping_key, fips_mode)?;
    match wrapping_key.len() {
        16 => unwrap_with::<aes::Aes128>(wrapping_key, wrapped_key, padded),
        24 => unwrap_with::<aes::Aes192>(wrapping_key, wrapped_key, padded),
        32 => unwrap_with::<aes::Aes256>(wrapping_key, wrapped_key, padded),
        _ => Err(HsmError::KeySizeRange),
    }
}

fn check_fips(wrapping_key: &[u8], fips_mode: bool) -> HsmResult<()> {
    if fips_mode && wrapping_key.len() == 16 {
        tracing::warn!("FIPS mode: rejecting AES-128 wrapping key — minimum 192-bit required");
        return Err(HsmError::KeySizeRange);
    }
    Ok(())
}

fn wrap_with<A>(wrapping_key: &[u8], key: &[u8], padded: bool) -> HsmResult<Vec<u8>>
where
    A: KeyInit + BlockCipher + BlockSizeUser<BlockSize = U16> + BlockEncrypt + BlockDecrypt,
{
    let kek = Kek::<A>::try_from(wrapping_key).map_err(|_| HsmError::KeySizeRange)?;
    let mut buf = vec![0u8; key.len().div_ceil(8).max(1) * 8 + 8];
    let res = if padded {
        kek.wrap_with_padding(key, &mut buf)
    } else {
        kek.wrap(key, &mut buf)
    };
    res.map_err(|_| HsmError::GeneralError)?;
    Ok(buf)
}

fn unwrap_with<A>(wrapping_key: &[u8], wrapped: &[u8], padded: bool) -> HsmResult<Vec<u8>>
where
    A: KeyInit + BlockCipher + BlockSizeUser<BlockSize = U16> + BlockEncrypt + BlockDecrypt,
{
    let kek = Kek::<A>::try_from(wrapping_key).map_err(|_| HsmError::KeySizeRange)?;
    let mut buf = vec![0u8; wrapped.len() - 8];
    let len = if padded {
        kek.unwrap_with_padding(wrapped, &mut buf).map(|k| k.len())
    } else {
        kek.unwrap(wrapped, &mut buf).map(|()| buf.len())
    };
    match len {
        Ok(n) => {
            // Scrub the dropped padding bytes before shrinking.
            buf[n..].zeroize();
            buf.truncate(n);
            Ok(buf)
        }
        Err(_) => {
            buf.zeroize(); // scrub partial key material on failure
            Err(HsmError::EncryptedDataInvalid)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 5649 §6, second example: 7-byte key under a 192-bit KEK.
    #[test]
    fn kwp_matches_rfc5649_vector() {
        let kek = hex::decode("5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8").unwrap();
        let key = hex::decode("466f7250617369").unwrap();
        let expected = hex::decode("afbeb0f07dfbf5419200f2ccb50bb24f").unwrap();
        assert_eq!(aes_key_wrap(&kek, &key, false, true).unwrap(), expected);
        assert_eq!(aes_key_unwrap(&kek, &expected, false, true).unwrap(), key);
        // RFC 3394 framing of the same mechanism family must not unwrap it.
        assert!(aes_key_unwrap(&kek, &expected, false, false).is_err());
    }

    #[test]
    fn kw_roundtrip_and_kwp_odd_lengths() {
        let kek = [7u8; 32];
        let key = [9u8; 32];
        let w = aes_key_wrap(&kek, &key, false, false).unwrap();
        assert_eq!(aes_key_unwrap(&kek, &w, false, false).unwrap(), key);
        assert!(aes_key_wrap(&kek, &key[..20], false, false).is_err());
        for n in [1, 8, 20, 33] {
            let w = aes_key_wrap(&kek, &key.repeat(2)[..n], false, true).unwrap();
            assert_eq!(aes_key_unwrap(&kek, &w, false, true).unwrap().len(), n);
        }
    }
}
