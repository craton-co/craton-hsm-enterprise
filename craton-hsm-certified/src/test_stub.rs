// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Craton Software Company
//! Test-only backend: forwards every required method to `AwsLcBackend` and
//! records that it was reached. With `corrupt` set it becomes a backend that
//! is wrong but self-consistent (GCM under a different key, RSA-PKCS#1 over
//! SHA-384 whatever hash was asked for), so roundtrip tests pass while known-
//! answer tests must fail.

use std::sync::atomic::{AtomicBool, Ordering};

use craton_hsm::crypto::awslc_backend::AwsLcBackend;
use craton_hsm::crypto::backend::CryptoBackend;
use craton_hsm::crypto::digest::DigestAccumulator;
use craton_hsm::crypto::sign::{HashAlg, OaepHash};
use craton_hsm::error::HsmResult;
use craton_hsm::pkcs11_abi::types::CK_MECHANISM_TYPE;
use craton_hsm::store::key_material::RawKeyMaterial;

#[derive(Default)]
pub(crate) struct StubBackend {
    corrupt: bool,
    reached: AtomicBool,
}

impl StubBackend {
    pub(crate) fn corrupting() -> Self {
        Self {
            corrupt: true,
            ..Self::default()
        }
    }

    pub(crate) fn was_reached(&self) -> bool {
        self.reached.load(Ordering::SeqCst)
    }

    fn hit(&self) {
        self.reached.store(true, Ordering::SeqCst);
    }

    fn key(&self, k: &[u8]) -> Vec<u8> {
        let mut k = k.to_vec();
        if self.corrupt {
            if let Some(b) = k.first_mut() {
                *b ^= 0x01;
            }
        }
        k
    }

    fn hash(&self, h: Option<HashAlg>) -> Option<HashAlg> {
        if self.corrupt {
            Some(HashAlg::Sha384)
        } else {
            h
        }
    }
}

macro_rules! fwd {
    ($($name:ident($($a:ident: $t:ty),*) -> $r:ty;)*) => {
        $(fn $name(&self, $($a: $t),*) -> $r {
            self.hit();
            AwsLcBackend.$name($($a),*)
        })*
    };
}

impl CryptoBackend for StubBackend {
    fn rsa_pkcs1v15_sign(&self, k: &[u8], d: &[u8], h: Option<HashAlg>) -> HsmResult<Vec<u8>> {
        self.hit();
        AwsLcBackend.rsa_pkcs1v15_sign(k, d, self.hash(h))
    }
    fn rsa_pkcs1v15_verify(
        &self,
        m: &[u8],
        e: &[u8],
        d: &[u8],
        s: &[u8],
        h: Option<HashAlg>,
    ) -> HsmResult<bool> {
        self.hit();
        AwsLcBackend.rsa_pkcs1v15_verify(m, e, d, s, self.hash(h))
    }
    fn aes_256_gcm_encrypt(&self, k: &[u8], p: &[u8]) -> HsmResult<Vec<u8>> {
        self.hit();
        AwsLcBackend.aes_256_gcm_encrypt(&self.key(k), p)
    }
    fn aes_256_gcm_decrypt(&self, k: &[u8], c: &[u8]) -> HsmResult<Vec<u8>> {
        self.hit();
        AwsLcBackend.aes_256_gcm_decrypt(&self.key(k), c)
    }
    fn aes_256_gcm_encrypt_with_iv(
        &self,
        k: &[u8],
        iv: &[u8],
        aad: &[u8],
        p: &[u8],
    ) -> HsmResult<Vec<u8>> {
        self.hit();
        AwsLcBackend.aes_256_gcm_encrypt_with_iv(&self.key(k), iv, aad, p)
    }
    fn aes_256_gcm_decrypt_with_iv(
        &self,
        k: &[u8],
        iv: &[u8],
        aad: &[u8],
        c: &[u8],
    ) -> HsmResult<Vec<u8>> {
        self.hit();
        AwsLcBackend.aes_256_gcm_decrypt_with_iv(&self.key(k), iv, aad, c)
    }

    fwd! {
        rsa_pkcs1v15_sign_recover(k: &[u8], d: &[u8]) -> HsmResult<Vec<u8>>;
        rsa_pss_sign(k: &[u8], d: &[u8], h: HashAlg) -> HsmResult<Vec<u8>>;
        rsa_pss_verify(m: &[u8], e: &[u8], d: &[u8], s: &[u8], h: HashAlg) -> HsmResult<bool>;
        ecdsa_p256_sign(k: &[u8], d: &[u8]) -> HsmResult<Vec<u8>>;
        ecdsa_p256_verify(k: &[u8], d: &[u8], s: &[u8]) -> HsmResult<bool>;
        ecdsa_p384_sign(k: &[u8], d: &[u8]) -> HsmResult<Vec<u8>>;
        ecdsa_p384_verify(k: &[u8], d: &[u8], s: &[u8]) -> HsmResult<bool>;
        ecdsa_p521_sign(k: &[u8], d: &[u8]) -> HsmResult<Vec<u8>>;
        ecdsa_p521_verify(k: &[u8], d: &[u8], s: &[u8]) -> HsmResult<bool>;
        ed25519_sign(k: &[u8], d: &[u8]) -> HsmResult<Vec<u8>>;
        ed25519_verify(k: &[u8], d: &[u8], s: &[u8]) -> HsmResult<bool>;
        rsa_pkcs1v15_sign_prehashed(k: &[u8], d: &[u8], h: HashAlg) -> HsmResult<Vec<u8>>;
        rsa_pkcs1v15_verify_prehashed(m: &[u8], e: &[u8], d: &[u8], s: &[u8], h: HashAlg) -> HsmResult<bool>;
        rsa_pss_sign_prehashed(k: &[u8], d: &[u8], h: HashAlg) -> HsmResult<Vec<u8>>;
        rsa_pss_verify_prehashed(m: &[u8], e: &[u8], d: &[u8], s: &[u8], h: HashAlg) -> HsmResult<bool>;
        ecdsa_p256_sign_prehashed(k: &[u8], d: &[u8]) -> HsmResult<Vec<u8>>;
        ecdsa_p256_verify_prehashed(k: &[u8], d: &[u8], s: &[u8]) -> HsmResult<bool>;
        ecdsa_p384_sign_prehashed(k: &[u8], d: &[u8]) -> HsmResult<Vec<u8>>;
        ecdsa_p384_verify_prehashed(k: &[u8], d: &[u8], s: &[u8]) -> HsmResult<bool>;
        ecdsa_p521_sign_prehashed(k: &[u8], d: &[u8]) -> HsmResult<Vec<u8>>;
        ecdsa_p521_verify_prehashed(k: &[u8], d: &[u8], s: &[u8]) -> HsmResult<bool>;
        aes_cbc_encrypt(k: &[u8], iv: &[u8], p: &[u8]) -> HsmResult<Vec<u8>>;
        aes_cbc_decrypt(k: &[u8], iv: &[u8], c: &[u8]) -> HsmResult<Vec<u8>>;
        aes_cbc_encrypt_unpadded(k: &[u8], iv: &[u8], p: &[u8]) -> HsmResult<Vec<u8>>;
        aes_ctr_encrypt(k: &[u8], iv: &[u8], p: &[u8]) -> HsmResult<Vec<u8>>;
        aes_ctr_decrypt(k: &[u8], iv: &[u8], c: &[u8]) -> HsmResult<Vec<u8>>;
        rsa_oaep_encrypt(m: &[u8], e: &[u8], p: &[u8], h: OaepHash, l: &[u8]) -> HsmResult<Vec<u8>>;
        rsa_oaep_decrypt(k: &[u8], c: &[u8], h: OaepHash, l: &[u8]) -> HsmResult<Vec<u8>>;
        rsa_pkcs1v15_verify_recover(m: &[u8], e: &[u8], s: &[u8]) -> HsmResult<Vec<u8>>;
        generate_aes_key(n: usize, f: bool) -> HsmResult<RawKeyMaterial>;
        generate_rsa_key_pair(b: u32, f: bool) -> HsmResult<(RawKeyMaterial, Vec<u8>, Vec<u8>)>;
        generate_ec_p256_key_pair() -> HsmResult<(RawKeyMaterial, Vec<u8>)>;
        generate_ec_p384_key_pair() -> HsmResult<(RawKeyMaterial, Vec<u8>)>;
        generate_ec_p521_key_pair() -> HsmResult<(RawKeyMaterial, Vec<u8>)>;
        generate_ed25519_key_pair() -> HsmResult<(RawKeyMaterial, Vec<u8>)>;
        compute_digest(m: CK_MECHANISM_TYPE, d: &[u8]) -> HsmResult<Vec<u8>>;
        digest_output_len(m: CK_MECHANISM_TYPE) -> HsmResult<usize>;
        create_hasher(m: CK_MECHANISM_TYPE) -> HsmResult<Box<dyn DigestAccumulator>>;
        aes_key_wrap(w: &[u8], k: &[u8], f: bool) -> HsmResult<Vec<u8>>;
        aes_key_unwrap(w: &[u8], k: &[u8], f: bool) -> HsmResult<Vec<u8>>;
        ecdh_p256(k: &[u8], p: &[u8], n: Option<usize>) -> HsmResult<RawKeyMaterial>;
        ecdh_p384(k: &[u8], p: &[u8], n: Option<usize>) -> HsmResult<RawKeyMaterial>;
        ecdh_p521(k: &[u8], p: &[u8], n: Option<usize>) -> HsmResult<RawKeyMaterial>;
        ecdh_p256_shared_secret(k: &[u8], p: &[u8]) -> HsmResult<RawKeyMaterial>;
        ecdh_p384_shared_secret(k: &[u8], p: &[u8]) -> HsmResult<RawKeyMaterial>;
        ecdh_p521_shared_secret(k: &[u8], p: &[u8]) -> HsmResult<RawKeyMaterial>;
    }
}
