// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Craton Software Company
//! Approved-mode enforcement wrapper for any [`CryptoBackend`].
//!
//! [`ApprovedModeBackend`] adapts an inner backend so that every
//! cryptographic operation is first gated through
//! [`check_mechanism_approved`] against an [`ApprovedModeConfig`] shared
//! via `Arc`. If the mechanism is not approved under the current FIPS
//! posture, the wrapper returns [`HsmError::MechanismInvalid`] **before**
//! the inner backend ever sees the call.
//!
//! This is the missing dispatch-boundary enforcement that audit finding M3
//! flagged: [`check_mechanism_approved`] existed as a free function but
//! no backend invoked it on its own operations. The wrapper provides a
//! turn-key opt-in for callers that want belt-and-braces enforcement
//! without modifying their underlying backend.
//!
//! ## Usage
//!
//! ```ignore
//! use std::sync::Arc;
//! use craton_hsm_certified::approved_mode::default_fips_config;
//! use craton_hsm_certified::approved_mode_wrapper::ApprovedModeBackend;
//!
//! let cfg = Arc::new(default_fips_config());
//! let inner = MyBackend::new();
//! let backend = ApprovedModeBackend::new(inner, cfg);
//! // Every call to `backend` is now gated by `cfg`.
//! ```
//!
//! ## Coverage
//!
//! The wrapper overrides every crypto method of [`CryptoBackend`],
//! defaulted ones included, gates it and forwards to the inner backend.
//! RSA is gated on the real modulus size (public ops from the modulus,
//! private ops from the modulus inside the PKCS#8 DER). ECDH is gated by
//! its curve. Mechanisms the classifier does not model (P-521, PQC, digests
//! other than SHA-1/SHA-2) are refused.

use std::sync::Arc;

use craton_hsm::crypto::backend::CryptoBackend;
use craton_hsm::crypto::digest::DigestAccumulator;
use craton_hsm::crypto::pqc::{HybridKemVariant, MlDsaVariant, MlKemVariant, SlhDsaVariant};
use craton_hsm::crypto::sign::{HashAlg, OaepHash};
use craton_hsm::error::{HsmError, HsmResult};
use craton_hsm::pkcs11_abi::constants::{CKM_SHA256, CKM_SHA384, CKM_SHA512, CKM_SHA_1};
use craton_hsm::pkcs11_abi::types::CK_MECHANISM_TYPE;
use craton_hsm::store::key_material::RawKeyMaterial;

use crate::approved_mode::{check_mechanism_approved, ApprovedModeConfig};

/// Wrapper that enforces an [`ApprovedModeConfig`] on every operation of
/// an inner [`CryptoBackend`].
///
/// Construct with [`ApprovedModeBackend::new`]; thereafter the wrapper is
/// itself a [`CryptoBackend`] and can be passed wherever the inner one
/// would have been. Rejections surface as [`HsmError::MechanismInvalid`]
/// — the same error variant a downstream backend would return for any
/// other unsupported mechanism — so existing error-handling code does not
/// need to change.
///
/// `B: Send + Sync` is implied by [`CryptoBackend`].
pub struct ApprovedModeBackend<B: CryptoBackend> {
    inner: B,
    config: Arc<ApprovedModeConfig>,
}

impl<B: CryptoBackend> ApprovedModeBackend<B> {
    /// Wrap `inner` with the approved-mode policy in `config`.
    ///
    /// The `Arc` is held by the wrapper for the lifetime of the
    /// backend; callers can share the same `Arc` across replicas to
    /// avoid duplicating the configuration.
    pub fn new(inner: B, config: Arc<ApprovedModeConfig>) -> Self {
        Self { inner, config }
    }

    /// Borrow the inner backend without giving up the wrapper.
    ///
    /// Intended for inspection / read-only diagnostics; callers who
    /// reach for this to bypass the policy gate are defeating the point
    /// of the wrapper.
    pub fn inner(&self) -> &B {
        &self.inner
    }

    /// Borrow the active configuration.
    pub fn config(&self) -> &ApprovedModeConfig {
        &self.config
    }

    /// Internal gate: check `mechanism` against the active policy and
    /// translate a rejection into [`HsmError::MechanismInvalid`].
    #[inline]
    fn gate(&self, mechanism: &str) -> HsmResult<()> {
        check_mechanism_approved(mechanism, &self.config).map_err(|_| HsmError::MechanismInvalid)
    }

    /// Gate an AES operation by its key length.
    fn gate_aes(&self, key: &[u8]) -> HsmResult<()> {
        self.gate(match key.len() {
            16 => "AES-128",
            24 => "AES-192",
            32 => "AES-256",
            _ => return Err(HsmError::MechanismInvalid),
        })
    }

    /// Gate a digest mechanism; anything the classifier cannot name is refused.
    fn gate_digest(&self, mech: CK_MECHANISM_TYPE) -> HsmResult<()> {
        self.gate(match mech {
            CKM_SHA_1 => "SHA-1",
            CKM_SHA256 => "SHA-256",
            CKM_SHA384 => "SHA-384",
            CKM_SHA512 => "SHA-512",
            _ => return Err(HsmError::MechanismInvalid),
        })
    }

    /// Gate an RSA operation by modulus size; prehashed variants must also
    /// pass the `allow_prehashed_signing` flag.
    fn gate_rsa_bits(&self, bits: u32, prehashed: bool) -> HsmResult<()> {
        self.gate(&format!("RSA-{bits}"))?;
        if prehashed {
            self.gate(&format!("RSA-{bits}-PREHASHED"))?;
        }
        Ok(())
    }

    /// Gate a public-key RSA operation on the bit length of `modulus`.
    fn gate_rsa_pub(&self, modulus: &[u8], prehashed: bool) -> HsmResult<()> {
        self.gate_rsa_bits(modulus_bits(modulus), prehashed)
    }

    /// Gate a private-key RSA operation on the modulus inside the PKCS#8 DER.
    fn gate_rsa_priv(&self, private_key_der: &[u8], prehashed: bool) -> HsmResult<()> {
        let modulus = rsa_pkcs8_modulus(private_key_der).ok_or(HsmError::KeyHandleInvalid)?;
        self.gate_rsa_bits(modulus_bits(modulus), prehashed)
    }
}

/// Bit length of a big-endian unsigned integer, ignoring leading zero bytes.
fn modulus_bits(m: &[u8]) -> u32 {
    let m = &m[m.iter().position(|&b| b != 0).unwrap_or(m.len())..];
    match m.first() {
        None => 0,
        Some(&b) => {
            u32::try_from((m.len() - 1) * 8 + (8 - b.leading_zeros() as usize)).unwrap_or(u32::MAX)
        }
    }
}

/// Split one DER TLV off `input` as `(tag, content, rest)`. Definite
/// lengths of up to four length bytes only.
fn der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, mut rest) = rest.split_first()?;
    let len = if first < 0x80 {
        first as usize
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let len = rest[..n].iter().fold(0usize, |a, &b| (a << 8) | b as usize);
        rest = &rest[n..];
        len
    };
    (rest.len() >= len).then(|| (tag, &rest[..len], &rest[len..]))
}

/// Modulus of a PKCS#8 `PrivateKeyInfo` wrapping a PKCS#1 `RSAPrivateKey`,
/// the private-key format every [`CryptoBackend`] RSA method takes.
pub(crate) fn rsa_pkcs8_modulus(der: &[u8]) -> Option<&[u8]> {
    let (0x30, info, _) = der_tlv(der)? else {
        return None;
    };
    let (0x02, _version, rest) = der_tlv(info)? else {
        return None;
    };
    let (0x30, _algorithm, rest) = der_tlv(rest)? else {
        return None;
    };
    let (0x04, key, _) = der_tlv(rest)? else {
        return None;
    };
    let (0x30, rsa, _) = der_tlv(key)? else {
        return None;
    };
    let (0x02, _version, rest) = der_tlv(rsa)? else {
        return None;
    };
    let (0x02, modulus, _) = der_tlv(rest)? else {
        return None;
    };
    Some(modulus)
}

impl<B: CryptoBackend> CryptoBackend for ApprovedModeBackend<B> {
    // ========================================================================
    // Signing — classical
    // ========================================================================

    fn rsa_pkcs1v15_sign(
        &self,
        private_key_der: &[u8],
        data: &[u8],
        hash_alg: Option<HashAlg>,
    ) -> HsmResult<Vec<u8>> {
        self.gate_rsa_priv(private_key_der, false)?;
        self.inner
            .rsa_pkcs1v15_sign(private_key_der, data, hash_alg)
    }

    fn rsa_pkcs1v15_sign_with_handle(
        &self,
        slot_id: u64,
        handle: u64,
        private_key_der: &[u8],
        data: &[u8],
        hash_alg: Option<HashAlg>,
    ) -> HsmResult<Vec<u8>> {
        self.gate_rsa_priv(private_key_der, false)?;
        self.inner
            .rsa_pkcs1v15_sign_with_handle(slot_id, handle, private_key_der, data, hash_alg)
    }

    fn rsa_pkcs1v15_verify_with_handle(
        &self,
        slot_id: u64,
        handle: u64,
        modulus: &[u8],
        public_exponent: &[u8],
        data: &[u8],
        signature: &[u8],
        hash_alg: Option<HashAlg>,
    ) -> HsmResult<bool> {
        self.gate_rsa_pub(modulus, false)?;
        self.inner.rsa_pkcs1v15_verify_with_handle(
            slot_id,
            handle,
            modulus,
            public_exponent,
            data,
            signature,
            hash_alg,
        )
    }

    fn rsa_pkcs1v15_sign_recover(&self, private_key_der: &[u8], data: &[u8]) -> HsmResult<Vec<u8>> {
        self.gate_rsa_priv(private_key_der, false)?;
        self.inner.rsa_pkcs1v15_sign_recover(private_key_der, data)
    }

    fn rsa_pkcs1v15_verify_recover(
        &self,
        modulus: &[u8],
        public_exponent: &[u8],
        signature: &[u8],
    ) -> HsmResult<Vec<u8>> {
        self.gate_rsa_pub(modulus, false)?;
        self.inner
            .rsa_pkcs1v15_verify_recover(modulus, public_exponent, signature)
    }

    fn rsa_pss_sign_with_handle(
        &self,
        slot_id: u64,
        handle: u64,
        private_key_der: &[u8],
        data: &[u8],
        hash_alg: HashAlg,
    ) -> HsmResult<Vec<u8>> {
        self.gate_rsa_priv(private_key_der, false)?;
        self.inner
            .rsa_pss_sign_with_handle(slot_id, handle, private_key_der, data, hash_alg)
    }

    fn rsa_pss_verify_with_handle(
        &self,
        slot_id: u64,
        handle: u64,
        modulus: &[u8],
        public_exponent: &[u8],
        data: &[u8],
        signature: &[u8],
        hash_alg: HashAlg,
    ) -> HsmResult<bool> {
        self.gate_rsa_pub(modulus, false)?;
        self.inner.rsa_pss_verify_with_handle(
            slot_id,
            handle,
            modulus,
            public_exponent,
            data,
            signature,
            hash_alg,
        )
    }

    fn rsa_pkcs1v15_verify(
        &self,
        modulus: &[u8],
        public_exponent: &[u8],
        data: &[u8],
        signature: &[u8],
        hash_alg: Option<HashAlg>,
    ) -> HsmResult<bool> {
        self.gate_rsa_pub(modulus, false)?;
        self.inner
            .rsa_pkcs1v15_verify(modulus, public_exponent, data, signature, hash_alg)
    }

    fn rsa_pss_sign(
        &self,
        private_key_der: &[u8],
        data: &[u8],
        hash_alg: HashAlg,
    ) -> HsmResult<Vec<u8>> {
        self.gate_rsa_priv(private_key_der, false)?;
        self.inner.rsa_pss_sign(private_key_der, data, hash_alg)
    }

    fn rsa_pss_verify(
        &self,
        modulus: &[u8],
        public_exponent: &[u8],
        data: &[u8],
        signature: &[u8],
        hash_alg: HashAlg,
    ) -> HsmResult<bool> {
        self.gate_rsa_pub(modulus, false)?;
        self.inner
            .rsa_pss_verify(modulus, public_exponent, data, signature, hash_alg)
    }

    fn ecdsa_p256_sign(&self, private_key_bytes: &[u8], data: &[u8]) -> HsmResult<Vec<u8>> {
        self.gate("ECDSA-P256")?;
        self.inner.ecdsa_p256_sign(private_key_bytes, data)
    }

    fn ecdsa_p256_verify(
        &self,
        public_key_sec1: &[u8],
        data: &[u8],
        signature_der: &[u8],
    ) -> HsmResult<bool> {
        self.gate("ECDSA-P256")?;
        self.inner
            .ecdsa_p256_verify(public_key_sec1, data, signature_der)
    }

    fn ecdsa_p384_sign(&self, private_key_bytes: &[u8], data: &[u8]) -> HsmResult<Vec<u8>> {
        self.gate("ECDSA-P384")?;
        self.inner.ecdsa_p384_sign(private_key_bytes, data)
    }

    fn ecdsa_p384_verify(
        &self,
        public_key_sec1: &[u8],
        data: &[u8],
        signature_der: &[u8],
    ) -> HsmResult<bool> {
        self.gate("ECDSA-P384")?;
        self.inner
            .ecdsa_p384_verify(public_key_sec1, data, signature_der)
    }

    fn ed25519_sign(&self, private_key_bytes: &[u8], data: &[u8]) -> HsmResult<Vec<u8>> {
        self.gate("Ed25519")?;
        self.inner.ed25519_sign(private_key_bytes, data)
    }

    fn ed25519_verify(
        &self,
        public_key_bytes: &[u8],
        data: &[u8],
        signature_bytes: &[u8],
    ) -> HsmResult<bool> {
        self.gate("Ed25519")?;
        self.inner
            .ed25519_verify(public_key_bytes, data, signature_bytes)
    }

    // ========================================================================
    // Signing — prehashed (the policy flag `allow_prehashed_signing` is
    // checked via the `-PREHASHED` suffix).
    // ========================================================================

    fn rsa_pkcs1v15_sign_prehashed(
        &self,
        private_key_der: &[u8],
        digest: &[u8],
        hash_alg: HashAlg,
    ) -> HsmResult<Vec<u8>> {
        self.gate_rsa_priv(private_key_der, true)?;
        self.inner
            .rsa_pkcs1v15_sign_prehashed(private_key_der, digest, hash_alg)
    }

    fn rsa_pkcs1v15_verify_prehashed(
        &self,
        modulus: &[u8],
        public_exponent: &[u8],
        digest: &[u8],
        signature: &[u8],
        hash_alg: HashAlg,
    ) -> HsmResult<bool> {
        self.gate_rsa_pub(modulus, true)?;
        self.inner.rsa_pkcs1v15_verify_prehashed(
            modulus,
            public_exponent,
            digest,
            signature,
            hash_alg,
        )
    }

    fn rsa_pss_sign_prehashed(
        &self,
        private_key_der: &[u8],
        digest: &[u8],
        hash_alg: HashAlg,
    ) -> HsmResult<Vec<u8>> {
        self.gate_rsa_priv(private_key_der, true)?;
        self.inner
            .rsa_pss_sign_prehashed(private_key_der, digest, hash_alg)
    }

    fn rsa_pss_verify_prehashed(
        &self,
        modulus: &[u8],
        public_exponent: &[u8],
        digest: &[u8],
        signature: &[u8],
        hash_alg: HashAlg,
    ) -> HsmResult<bool> {
        self.gate_rsa_pub(modulus, true)?;
        self.inner
            .rsa_pss_verify_prehashed(modulus, public_exponent, digest, signature, hash_alg)
    }

    fn rsa_pkcs1v15_sign_prehashed_with_handle(
        &self,
        slot_id: u64,
        handle: u64,
        private_key_der: &[u8],
        digest: &[u8],
        hash_alg: HashAlg,
    ) -> HsmResult<Vec<u8>> {
        self.gate_rsa_priv(private_key_der, true)?;
        self.inner.rsa_pkcs1v15_sign_prehashed_with_handle(
            slot_id,
            handle,
            private_key_der,
            digest,
            hash_alg,
        )
    }

    fn rsa_pkcs1v15_verify_prehashed_with_handle(
        &self,
        slot_id: u64,
        handle: u64,
        modulus: &[u8],
        public_exponent: &[u8],
        digest: &[u8],
        signature: &[u8],
        hash_alg: HashAlg,
    ) -> HsmResult<bool> {
        self.gate_rsa_pub(modulus, true)?;
        self.inner.rsa_pkcs1v15_verify_prehashed_with_handle(
            slot_id,
            handle,
            modulus,
            public_exponent,
            digest,
            signature,
            hash_alg,
        )
    }

    fn rsa_pss_sign_prehashed_with_handle(
        &self,
        slot_id: u64,
        handle: u64,
        private_key_der: &[u8],
        digest: &[u8],
        hash_alg: HashAlg,
    ) -> HsmResult<Vec<u8>> {
        self.gate_rsa_priv(private_key_der, true)?;
        self.inner.rsa_pss_sign_prehashed_with_handle(
            slot_id,
            handle,
            private_key_der,
            digest,
            hash_alg,
        )
    }

    fn rsa_pss_verify_prehashed_with_handle(
        &self,
        slot_id: u64,
        handle: u64,
        modulus: &[u8],
        public_exponent: &[u8],
        digest: &[u8],
        signature: &[u8],
        hash_alg: HashAlg,
    ) -> HsmResult<bool> {
        self.gate_rsa_pub(modulus, true)?;
        self.inner.rsa_pss_verify_prehashed_with_handle(
            slot_id,
            handle,
            modulus,
            public_exponent,
            digest,
            signature,
            hash_alg,
        )
    }

    fn ecdsa_p256_sign_prehashed(
        &self,
        private_key_bytes: &[u8],
        digest: &[u8],
    ) -> HsmResult<Vec<u8>> {
        self.gate("ECDSA-P256")?;
        self.gate("ECDSA-P256-PREHASHED")?;
        self.inner
            .ecdsa_p256_sign_prehashed(private_key_bytes, digest)
    }

    fn ecdsa_p256_verify_prehashed(
        &self,
        public_key_sec1: &[u8],
        digest: &[u8],
        signature_der: &[u8],
    ) -> HsmResult<bool> {
        self.gate("ECDSA-P256")?;
        self.gate("ECDSA-P256-PREHASHED")?;
        self.inner
            .ecdsa_p256_verify_prehashed(public_key_sec1, digest, signature_der)
    }

    fn ecdsa_p384_sign_prehashed(
        &self,
        private_key_bytes: &[u8],
        digest: &[u8],
    ) -> HsmResult<Vec<u8>> {
        self.gate("ECDSA-P384")?;
        self.gate("ECDSA-P384-PREHASHED")?;
        self.inner
            .ecdsa_p384_sign_prehashed(private_key_bytes, digest)
    }

    fn ecdsa_p384_verify_prehashed(
        &self,
        public_key_sec1: &[u8],
        digest: &[u8],
        signature_der: &[u8],
    ) -> HsmResult<bool> {
        self.gate("ECDSA-P384")?;
        self.gate("ECDSA-P384-PREHASHED")?;
        self.inner
            .ecdsa_p384_verify_prehashed(public_key_sec1, digest, signature_der)
    }

    // ========================================================================
    // Encryption
    // ========================================================================

    fn aes_256_gcm_encrypt(&self, key: &[u8], plaintext: &[u8]) -> HsmResult<Vec<u8>> {
        self.gate("AES-256")?;
        self.inner.aes_256_gcm_encrypt(key, plaintext)
    }

    fn aes_256_gcm_decrypt(&self, key: &[u8], data: &[u8]) -> HsmResult<Vec<u8>> {
        self.gate("AES-256")?;
        self.inner.aes_256_gcm_decrypt(key, data)
    }

    fn aes_cbc_encrypt(&self, key: &[u8], iv: &[u8], plaintext: &[u8]) -> HsmResult<Vec<u8>> {
        // Use the key length to choose the appropriate mechanism string.
        let mech = match key.len() {
            16 => "AES-128",
            24 => "AES-192",
            32 => "AES-256",
            _ => return Err(HsmError::MechanismInvalid),
        };
        self.gate(mech)?;
        self.inner.aes_cbc_encrypt(key, iv, plaintext)
    }

    fn aes_cbc_decrypt(&self, key: &[u8], iv: &[u8], ciphertext: &[u8]) -> HsmResult<Vec<u8>> {
        let mech = match key.len() {
            16 => "AES-128",
            24 => "AES-192",
            32 => "AES-256",
            _ => return Err(HsmError::MechanismInvalid),
        };
        self.gate(mech)?;
        self.inner.aes_cbc_decrypt(key, iv, ciphertext)
    }

    fn aes_cbc_encrypt_unpadded(
        &self,
        key: &[u8],
        iv: &[u8],
        plaintext: &[u8],
    ) -> HsmResult<Vec<u8>> {
        self.gate_aes(key)?;
        self.inner.aes_cbc_encrypt_unpadded(key, iv, plaintext)
    }

    fn aes_cbc_decrypt_unpadded(
        &self,
        key: &[u8],
        iv: &[u8],
        ciphertext: &[u8],
    ) -> HsmResult<Vec<u8>> {
        self.gate_aes(key)?;
        self.inner.aes_cbc_decrypt_unpadded(key, iv, ciphertext)
    }

    fn aes_ctr_encrypt(&self, key: &[u8], iv: &[u8], plaintext: &[u8]) -> HsmResult<Vec<u8>> {
        let mech = match key.len() {
            16 => "AES-128",
            24 => "AES-192",
            32 => "AES-256",
            _ => return Err(HsmError::MechanismInvalid),
        };
        self.gate(mech)?;
        self.inner.aes_ctr_encrypt(key, iv, plaintext)
    }

    fn aes_ctr_decrypt(&self, key: &[u8], iv: &[u8], ciphertext: &[u8]) -> HsmResult<Vec<u8>> {
        let mech = match key.len() {
            16 => "AES-128",
            24 => "AES-192",
            32 => "AES-256",
            _ => return Err(HsmError::MechanismInvalid),
        };
        self.gate(mech)?;
        self.inner.aes_ctr_decrypt(key, iv, ciphertext)
    }

    fn rsa_oaep_encrypt(
        &self,
        modulus: &[u8],
        public_exponent: &[u8],
        plaintext: &[u8],
        hash_alg: OaepHash,
    ) -> HsmResult<Vec<u8>> {
        self.gate_rsa_pub(modulus, false)?;
        self.inner
            .rsa_oaep_encrypt(modulus, public_exponent, plaintext, hash_alg)
    }

    fn rsa_oaep_decrypt(
        &self,
        private_key_der: &[u8],
        ciphertext: &[u8],
        hash_alg: OaepHash,
    ) -> HsmResult<Vec<u8>> {
        self.gate_rsa_priv(private_key_der, false)?;
        self.inner
            .rsa_oaep_decrypt(private_key_der, ciphertext, hash_alg)
    }

    fn rsa_oaep_encrypt_with_handle(
        &self,
        slot_id: u64,
        handle: u64,
        modulus: &[u8],
        public_exponent: &[u8],
        plaintext: &[u8],
        hash_alg: OaepHash,
        label: &[u8],
    ) -> HsmResult<Vec<u8>> {
        self.gate_rsa_pub(modulus, false)?;
        self.inner.rsa_oaep_encrypt_with_handle(
            slot_id,
            handle,
            modulus,
            public_exponent,
            plaintext,
            hash_alg,
            label,
        )
    }

    fn rsa_oaep_decrypt_with_handle(
        &self,
        slot_id: u64,
        handle: u64,
        private_key_der: &[u8],
        ciphertext: &[u8],
        hash_alg: OaepHash,
        label: &[u8],
    ) -> HsmResult<Vec<u8>> {
        self.gate_rsa_priv(private_key_der, false)?;
        self.inner.rsa_oaep_decrypt_with_handle(
            slot_id,
            handle,
            private_key_der,
            ciphertext,
            hash_alg,
            label,
        )
    }

    // ========================================================================
    // Key generation
    // ========================================================================

    fn generate_aes_key(&self, key_len_bytes: usize, fips_mode: bool) -> HsmResult<RawKeyMaterial> {
        let mech = match key_len_bytes {
            16 => "AES-128",
            24 => "AES-192",
            32 => "AES-256",
            _ => return Err(HsmError::MechanismInvalid),
        };
        self.gate(mech)?;
        self.inner.generate_aes_key(key_len_bytes, fips_mode)
    }

    fn supports_rsa_private_ops(&self) -> bool {
        self.inner.supports_rsa_private_ops()
    }

    fn generate_rsa_key_pair(
        &self,
        modulus_bits: u32,
        fips_mode: bool,
    ) -> HsmResult<(RawKeyMaterial, Vec<u8>, Vec<u8>)> {
        // We know the exact bit length at keygen time, so use it.
        let mech = format!("RSA-{modulus_bits}");
        self.gate(&mech)?;
        self.inner.generate_rsa_key_pair(modulus_bits, fips_mode)
    }

    fn generate_ec_p256_key_pair(&self) -> HsmResult<(RawKeyMaterial, Vec<u8>)> {
        self.gate("ECDSA-P256")?;
        self.inner.generate_ec_p256_key_pair()
    }

    fn generate_ec_p384_key_pair(&self) -> HsmResult<(RawKeyMaterial, Vec<u8>)> {
        self.gate("ECDSA-P384")?;
        self.inner.generate_ec_p384_key_pair()
    }

    fn generate_ed25519_key_pair(&self) -> HsmResult<(RawKeyMaterial, Vec<u8>)> {
        self.gate("Ed25519")?;
        self.inner.generate_ed25519_key_pair()
    }

    // ========================================================================
    // Digest
    // ========================================================================

    fn compute_digest(&self, mechanism: CK_MECHANISM_TYPE, data: &[u8]) -> HsmResult<Vec<u8>> {
        self.gate_digest(mechanism)?;
        self.inner.compute_digest(mechanism, data)
    }

    fn digest_output_len(&self, mechanism: CK_MECHANISM_TYPE) -> HsmResult<usize> {
        // Length lookup is metadata, not a crypto op — pass through
        // without gating so callers can still query the output length
        // of a mechanism the policy does not permit.
        self.inner.digest_output_len(mechanism)
    }

    fn create_hasher(&self, mechanism: CK_MECHANISM_TYPE) -> HsmResult<Box<dyn DigestAccumulator>> {
        self.gate_digest(mechanism)?;
        self.inner.create_hasher(mechanism)
    }

    // ========================================================================
    // Key wrap / unwrap
    // ========================================================================

    fn aes_key_wrap(
        &self,
        wrapping_key: &[u8],
        key_to_wrap: &[u8],
        fips_mode: bool,
    ) -> HsmResult<Vec<u8>> {
        let mech = match wrapping_key.len() {
            16 => "AES-128",
            24 => "AES-192",
            32 => "AES-256",
            _ => return Err(HsmError::MechanismInvalid),
        };
        self.gate(mech)?;
        self.inner
            .aes_key_wrap(wrapping_key, key_to_wrap, fips_mode)
    }

    fn aes_key_unwrap(
        &self,
        wrapping_key: &[u8],
        wrapped_key: &[u8],
        fips_mode: bool,
    ) -> HsmResult<Vec<u8>> {
        let mech = match wrapping_key.len() {
            16 => "AES-128",
            24 => "AES-192",
            32 => "AES-256",
            _ => return Err(HsmError::MechanismInvalid),
        };
        self.gate(mech)?;
        self.inner
            .aes_key_unwrap(wrapping_key, wrapped_key, fips_mode)
    }

    // ========================================================================
    // Key derivation — ECDH is gated by its curve.
    // ========================================================================

    fn ecdh_p256(
        &self,
        private_key_bytes: &[u8],
        peer_public_key_sec1: &[u8],
        okm_len: Option<usize>,
    ) -> HsmResult<RawKeyMaterial> {
        self.gate("ECDSA-P256")?;
        self.inner
            .ecdh_p256(private_key_bytes, peer_public_key_sec1, okm_len)
    }

    fn ecdh_p384(
        &self,
        private_key_bytes: &[u8],
        peer_public_key_sec1: &[u8],
        okm_len: Option<usize>,
    ) -> HsmResult<RawKeyMaterial> {
        self.gate("ECDSA-P384")?;
        self.inner
            .ecdh_p384(private_key_bytes, peer_public_key_sec1, okm_len)
    }

    // shortcut: the classifier has no P-521 entry, so every P-521 call is refused
    // as unapproved; add `ECDSA-P521` to `ApprovedModeConfig` when a deployment needs it.
    fn ecdsa_p521_sign(&self, private_key_bytes: &[u8], data: &[u8]) -> HsmResult<Vec<u8>> {
        self.gate("ECDSA-P521")?;
        self.inner.ecdsa_p521_sign(private_key_bytes, data)
    }

    fn ecdsa_p521_verify(
        &self,
        public_key_sec1: &[u8],
        data: &[u8],
        signature: &[u8],
    ) -> HsmResult<bool> {
        self.gate("ECDSA-P521")?;
        self.inner
            .ecdsa_p521_verify(public_key_sec1, data, signature)
    }

    fn ecdsa_p521_sign_prehashed(
        &self,
        private_key_bytes: &[u8],
        digest: &[u8],
    ) -> HsmResult<Vec<u8>> {
        self.gate("ECDSA-P521")?;
        self.gate("ECDSA-P521-PREHASHED")?;
        self.inner
            .ecdsa_p521_sign_prehashed(private_key_bytes, digest)
    }

    fn ecdsa_p521_verify_prehashed(
        &self,
        public_key_sec1: &[u8],
        digest: &[u8],
        signature: &[u8],
    ) -> HsmResult<bool> {
        self.gate("ECDSA-P521")?;
        self.gate("ECDSA-P521-PREHASHED")?;
        self.inner
            .ecdsa_p521_verify_prehashed(public_key_sec1, digest, signature)
    }

    fn generate_ec_p521_key_pair(&self) -> HsmResult<(RawKeyMaterial, Vec<u8>)> {
        self.gate("ECDSA-P521")?;
        self.inner.generate_ec_p521_key_pair()
    }

    fn ecdh_p521(
        &self,
        private_key_bytes: &[u8],
        peer_public_key_sec1: &[u8],
        okm_len: Option<usize>,
    ) -> HsmResult<RawKeyMaterial> {
        self.gate("ECDSA-P521")?;
        self.inner
            .ecdh_p521(private_key_bytes, peer_public_key_sec1, okm_len)
    }

    fn ecdh_p256_shared_secret(
        &self,
        private_key_bytes: &[u8],
        peer_public_key_sec1: &[u8],
    ) -> HsmResult<RawKeyMaterial> {
        self.gate("ECDSA-P256")?;
        self.inner
            .ecdh_p256_shared_secret(private_key_bytes, peer_public_key_sec1)
    }

    fn ecdh_p384_shared_secret(
        &self,
        private_key_bytes: &[u8],
        peer_public_key_sec1: &[u8],
    ) -> HsmResult<RawKeyMaterial> {
        self.gate("ECDSA-P384")?;
        self.inner
            .ecdh_p384_shared_secret(private_key_bytes, peer_public_key_sec1)
    }

    fn ecdh_p521_shared_secret(
        &self,
        private_key_bytes: &[u8],
        peer_public_key_sec1: &[u8],
    ) -> HsmResult<RawKeyMaterial> {
        self.gate("ECDSA-P521")?;
        self.inner
            .ecdh_p521_shared_secret(private_key_bytes, peer_public_key_sec1)
    }

    fn aes_256_gcm_encrypt_with_iv(
        &self,
        key: &[u8],
        iv: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> HsmResult<Vec<u8>> {
        self.gate_aes(key)?;
        self.inner
            .aes_256_gcm_encrypt_with_iv(key, iv, aad, plaintext)
    }

    fn aes_256_gcm_decrypt_with_iv(
        &self,
        key: &[u8],
        iv: &[u8],
        aad: &[u8],
        data: &[u8],
    ) -> HsmResult<Vec<u8>> {
        self.gate_aes(key)?;
        self.inner.aes_256_gcm_decrypt_with_iv(key, iv, aad, data)
    }

    // shortcut: the classifier has no PQC entries, so every ML-KEM / ML-DSA /
    // SLH-DSA / hybrid call is refused as unapproved; model them in
    // `ApprovedModeConfig` when a deployment needs PQC in approved mode.
    fn ml_kem_keygen(&self, variant: MlKemVariant) -> HsmResult<(RawKeyMaterial, Vec<u8>)> {
        self.gate("ML-KEM")?;
        self.inner.ml_kem_keygen(variant)
    }

    fn ml_kem_encapsulate(
        &self,
        ek_bytes: &[u8],
        variant: MlKemVariant,
    ) -> HsmResult<(Vec<u8>, Vec<u8>)> {
        self.gate("ML-KEM")?;
        self.inner.ml_kem_encapsulate(ek_bytes, variant)
    }

    fn ml_kem_decapsulate(
        &self,
        dk_seed: &[u8],
        ciphertext: &[u8],
        variant: MlKemVariant,
    ) -> HsmResult<Vec<u8>> {
        self.gate("ML-KEM")?;
        self.inner.ml_kem_decapsulate(dk_seed, ciphertext, variant)
    }

    fn ml_dsa_keygen(&self, variant: MlDsaVariant) -> HsmResult<(RawKeyMaterial, Vec<u8>)> {
        self.gate("ML-DSA")?;
        self.inner.ml_dsa_keygen(variant)
    }

    fn ml_dsa_sign(
        &self,
        signing_key_seed: &[u8],
        data: &[u8],
        variant: MlDsaVariant,
    ) -> HsmResult<Vec<u8>> {
        self.gate("ML-DSA")?;
        self.inner.ml_dsa_sign(signing_key_seed, data, variant)
    }

    fn ml_dsa_verify(
        &self,
        verifying_key_bytes: &[u8],
        data: &[u8],
        signature: &[u8],
        variant: MlDsaVariant,
    ) -> HsmResult<bool> {
        self.gate("ML-DSA")?;
        self.inner
            .ml_dsa_verify(verifying_key_bytes, data, signature, variant)
    }

    fn slh_dsa_keygen(&self, variant: SlhDsaVariant) -> HsmResult<(RawKeyMaterial, Vec<u8>)> {
        self.gate("SLH-DSA")?;
        self.inner.slh_dsa_keygen(variant)
    }

    fn slh_dsa_sign(
        &self,
        signing_key_bytes: &[u8],
        data: &[u8],
        variant: SlhDsaVariant,
    ) -> HsmResult<Vec<u8>> {
        self.gate("SLH-DSA")?;
        self.inner.slh_dsa_sign(signing_key_bytes, data, variant)
    }

    fn slh_dsa_verify(
        &self,
        verifying_key_bytes: &[u8],
        data: &[u8],
        signature: &[u8],
        variant: SlhDsaVariant,
    ) -> HsmResult<bool> {
        self.gate("SLH-DSA")?;
        self.inner
            .slh_dsa_verify(verifying_key_bytes, data, signature, variant)
    }

    fn hybrid_sign(
        &self,
        ml_dsa_sk_seed: &[u8],
        ecdsa_sk_bytes: &[u8],
        data: &[u8],
    ) -> HsmResult<Vec<u8>> {
        self.gate("ML-DSA")?;
        self.gate("ECDSA-P256")?;
        self.inner.hybrid_sign(ml_dsa_sk_seed, ecdsa_sk_bytes, data)
    }

    fn hybrid_verify(
        &self,
        ml_dsa_vk_bytes: &[u8],
        ecdsa_pk_sec1: &[u8],
        data: &[u8],
        combined_signature: &[u8],
    ) -> HsmResult<bool> {
        self.gate("ML-DSA")?;
        self.gate("ECDSA-P256")?;
        self.inner
            .hybrid_verify(ml_dsa_vk_bytes, ecdsa_pk_sec1, data, combined_signature)
    }

    fn hybrid_kem_keygen(&self, variant: HybridKemVariant) -> HsmResult<(RawKeyMaterial, Vec<u8>)> {
        self.gate("X25519-ML-KEM")?;
        self.inner.hybrid_kem_keygen(variant)
    }

    fn hybrid_kem_encapsulate(
        &self,
        composite_ek: &[u8],
        variant: HybridKemVariant,
    ) -> HsmResult<(Vec<u8>, Vec<u8>)> {
        self.gate("X25519-ML-KEM")?;
        self.inner.hybrid_kem_encapsulate(composite_ek, variant)
    }

    fn hybrid_kem_decapsulate(
        &self,
        composite_dk: &[u8],
        composite_ct: &[u8],
        variant: HybridKemVariant,
    ) -> HsmResult<Vec<u8>> {
        self.gate("X25519-ML-KEM")?;
        self.inner
            .hybrid_kem_decapsulate(composite_dk, composite_ct, variant)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use craton_hsm::crypto::awslc_backend::AwsLcBackend;
    use std::sync::Arc;

    use crate::approved_mode::default_fips_config;
    use crate::hex_util::hex_decode;
    use crate::test_harness::RSA_KAT_PKCS8_HEX;
    use crate::test_stub::StubBackend;

    #[test]
    fn wrapper_rejects_unapproved_mechanism() {
        // Ed25519 is not approved under the default FIPS config.
        let cfg = Arc::new(default_fips_config());
        let backend = ApprovedModeBackend::new(AwsLcBackend, cfg);

        let err = backend
            .generate_ed25519_key_pair()
            .expect_err("Ed25519 keygen must be rejected under default FIPS config");
        assert!(
            matches!(err, HsmError::MechanismInvalid),
            "expected MechanismInvalid, got {err:?}"
        );
    }

    #[test]
    fn wrapper_rejects_aes_128_under_strict_config() {
        let cfg = Arc::new(default_fips_config());
        let backend = ApprovedModeBackend::new(AwsLcBackend, cfg);

        // AES-128 (16-byte key) is excluded from the strict profile.
        let key = [0u8; 16];
        let iv = [0u8; 16];
        let err = backend
            .aes_cbc_encrypt(&key, &iv, b"hello")
            .expect_err("AES-128 must be rejected under default FIPS config");
        assert!(matches!(err, HsmError::MechanismInvalid));
    }

    #[test]
    fn wrapper_permits_approved_mechanism() {
        // ECDSA-P256 keygen passes the gate, even if the resulting keygen
        // succeeds or fails inside the inner backend.
        let cfg = Arc::new(default_fips_config());
        let backend = ApprovedModeBackend::new(AwsLcBackend, cfg);
        let _ = backend
            .generate_ec_p256_key_pair()
            .expect("ECDSA-P256 keygen passes the gate and the backend succeeds");
    }

    #[test]
    fn wrapper_permits_aes_256_encrypt_decrypt() {
        let cfg = Arc::new(default_fips_config());
        let backend = ApprovedModeBackend::new(AwsLcBackend, cfg);
        let key = [0x42u8; 32];
        let pt = b"approved-mode-wrapper roundtrip";
        let ct = backend
            .aes_256_gcm_encrypt(&key, pt)
            .expect("AES-256-GCM encrypt passes the gate");
        let recovered = backend
            .aes_256_gcm_decrypt(&key, &ct)
            .expect("AES-256-GCM decrypt passes the gate");
        assert_eq!(recovered, pt);
    }

    #[test]
    fn wrapper_rejects_sub_2048_rsa_keygen() {
        // RSA-1024 falls below the policy minimum.
        let cfg = Arc::new(default_fips_config());
        let backend = ApprovedModeBackend::new(AwsLcBackend, cfg);
        let err = backend
            .generate_rsa_key_pair(1024, true)
            .expect_err("RSA-1024 must be rejected under default FIPS config");
        assert!(matches!(err, HsmError::MechanismInvalid));
    }

    fn stub_wrapper(cfg: ApprovedModeConfig) -> ApprovedModeBackend<StubBackend> {
        ApprovedModeBackend::new(StubBackend::default(), Arc::new(cfg))
    }

    fn kat_key() -> Vec<u8> {
        hex_decode(RSA_KAT_PKCS8_HEX).unwrap()
    }

    fn refused<T: std::fmt::Debug>(r: HsmResult<T>) -> bool {
        matches!(r, Err(HsmError::MechanismInvalid))
    }

    /// 1024-bit modulus with a leading zero byte, as PKCS#11 often stores it.
    fn modulus_1024() -> Vec<u8> {
        let mut m = vec![0u8];
        m.extend([0xC5u8; 128]);
        m
    }

    #[test]
    fn wrapper_gates_defaulted_unpadded_cbc_and_recover() {
        let b = stub_wrapper(default_fips_config());
        // AES-128 is outside the strict profile.
        assert!(refused(
            b.aes_cbc_encrypt_unpadded(&[0; 16], &[0; 16], &[0; 16])
        ));
        assert!(refused(
            b.aes_cbc_decrypt_unpadded(&[0; 16], &[0; 16], &[0; 16])
        ));
        assert!(refused(b.rsa_pkcs1v15_verify_recover(
            &modulus_1024(),
            &[1, 0, 1],
            &[0; 128]
        )));
        assert!(!b.inner().was_reached());

        // Approved calls must reach the inner backend, not the core default.
        let _ = b.aes_cbc_encrypt_unpadded(&[7; 32], &[0; 16], &[0; 16]);
        assert!(b.inner().was_reached());
        let b = stub_wrapper(default_fips_config());
        let _ = b.rsa_pkcs1v15_sign_recover(&kat_key(), b"x");
        assert!(b.inner().was_reached());
    }

    #[test]
    fn wrapper_refuses_pqc_not_modelled_by_policy() {
        let b = stub_wrapper(default_fips_config());
        assert!(refused(b.ml_kem_keygen(MlKemVariant::MlKem768)));
        assert!(refused(b.ml_dsa_keygen(MlDsaVariant::MlDsa65)));
        assert!(refused(b.slh_dsa_keygen(SlhDsaVariant::Sha2_128s)));
        assert!(refused(
            b.hybrid_kem_keygen(HybridKemVariant::X25519MlKem768)
        ));
    }

    #[test]
    fn wrapper_gates_rsa_on_real_modulus_size() {
        let b = stub_wrapper(default_fips_config());
        let m = modulus_1024();
        let e = [1u8, 0, 1];
        assert!(refused(b.rsa_pkcs1v15_verify(
            &m,
            &e,
            b"m",
            &[0; 128],
            Some(HashAlg::Sha256)
        )));
        assert!(refused(b.rsa_pss_verify(
            &m,
            &e,
            b"m",
            &[0; 128],
            HashAlg::Sha256
        )));
        assert!(refused(b.rsa_oaep_encrypt(
            &m,
            &e,
            b"m",
            OaepHash::Sha256,
            b""
        )));
        assert!(!b.inner().was_reached(), "1024-bit RSA reached the backend");

        // 2048-bit private key passes the default policy...
        b.rsa_pkcs1v15_sign(&kat_key(), b"m", Some(HashAlg::Sha256))
            .unwrap();
        assert!(b.inner().was_reached());

        // ...but not a 3072-bit minimum, under which 4096 must pass.
        let mut cfg = default_fips_config();
        cfg.min_rsa_key_bits = 3072;
        let b = stub_wrapper(cfg);
        assert!(refused(b.rsa_pkcs1v15_sign(
            &kat_key(),
            b"m",
            Some(HashAlg::Sha256)
        )));
        assert!(refused(b.rsa_oaep_decrypt(
            &kat_key(),
            &[0; 256],
            OaepHash::Sha256,
            b""
        )));
        assert!(!b.inner().was_reached());
        let m4096 = [0xC5u8; 512];
        let r = b.rsa_pkcs1v15_verify(&m4096, &e, b"m", &[0; 512], Some(HashAlg::Sha256));
        assert!(!refused(r), "RSA-4096 refused under a 3072-bit minimum");
        assert!(b.inner().was_reached());
    }

    #[test]
    fn wrapper_refuses_sha1_and_unmapped_digests() {
        let b = stub_wrapper(default_fips_config());
        assert!(refused(b.compute_digest(CKM_SHA_1, b"abc")));
        assert!(refused(b.create_hasher(CKM_SHA_1).map(|_| ())));
        assert!(refused(b.compute_digest(0xDEAD, b"abc")));
        assert!(refused(b.create_hasher(0xDEAD).map(|_| ())));
        assert!(!b.inner().was_reached());
        b.compute_digest(CKM_SHA256, b"abc").unwrap();
    }

    #[test]
    fn config_accessor_returns_active_policy() {
        let cfg = Arc::new(default_fips_config());
        let backend = ApprovedModeBackend::new(AwsLcBackend, Arc::clone(&cfg));
        // The wrapper exposes the same numeric minimum the caller set.
        assert_eq!(backend.config().min_rsa_key_bits, cfg.min_rsa_key_bits);
    }
}
