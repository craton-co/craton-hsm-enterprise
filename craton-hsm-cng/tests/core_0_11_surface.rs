// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Craton Software Company
//! The core 0.11.5 trait additions on CNG, cross-checked against core's
//! software implementations: P-521, raw ECDH `Z`, GCM with a caller IV and
//! AAD, and RFC 3394 key wrap.

#![cfg(target_os = "windows")]

use craton_hsm::crypto::backend::CryptoBackend;
use craton_hsm::crypto::{derive, encrypt, keygen, sign, wrap};
use craton_hsm_cng::CngBackend;

#[test]
fn p521_signatures_interoperate_with_core() {
    let be = CngBackend::new(false);
    let (sk, pk) = be.generate_ec_p521_key_pair().unwrap();
    assert_eq!(pk.len(), 133);
    let sig = be.ecdsa_p521_sign(sk.as_bytes(), b"msg").unwrap();
    assert!(sign::ecdsa_p521_verify(&pk, b"msg", &sig).unwrap());

    let (sk2, pk2) = keygen::generate_ec_p521_key_pair().unwrap();
    let sig2 = sign::ecdsa_p521_sign(sk2.as_bytes(), b"msg").unwrap();
    assert!(be.ecdsa_p521_verify(&pk2, b"msg", &sig2).unwrap());
    assert!(!be.ecdsa_p521_verify(&pk2, b"other", &sig2).unwrap());
}

#[test]
fn ecdh_shared_secrets_match_core() {
    let be = CngBackend::new(false);
    let (a256, _) = keygen::generate_ec_p256_key_pair().unwrap();
    let (_, b256) = keygen::generate_ec_p256_key_pair().unwrap();
    let (a384, _) = keygen::generate_ec_p384_key_pair().unwrap();
    let (_, b384) = keygen::generate_ec_p384_key_pair().unwrap();
    let (a521, _) = keygen::generate_ec_p521_key_pair().unwrap();
    let (_, b521) = keygen::generate_ec_p521_key_pair().unwrap();
    assert_eq!(
        be.ecdh_p256_shared_secret(a256.as_bytes(), &b256)
            .unwrap()
            .as_bytes(),
        derive::ecdh_p256_shared_secret(a256.as_bytes(), &b256)
            .unwrap()
            .as_bytes()
    );
    assert_eq!(
        be.ecdh_p384_shared_secret(a384.as_bytes(), &b384)
            .unwrap()
            .as_bytes(),
        derive::ecdh_p384_shared_secret(a384.as_bytes(), &b384)
            .unwrap()
            .as_bytes()
    );
    assert_eq!(
        be.ecdh_p521_shared_secret(a521.as_bytes(), &b521)
            .unwrap()
            .as_bytes(),
        derive::ecdh_p521_shared_secret(a521.as_bytes(), &b521)
            .unwrap()
            .as_bytes()
    );
}

#[test]
fn gcm_with_iv_and_aad_matches_core_for_every_key_size() {
    let be = CngBackend::new(false);
    let iv = [7u8; 12];
    // Core 0.11.5 takes 256-bit GCM keys only.
    for len in [32] {
        let key = vec![0x42u8; len];
        let ct = be
            .aes_256_gcm_encrypt_with_iv(&key, &iv, b"aad", b"plaintext")
            .unwrap();
        assert_eq!(
            ct,
            encrypt::aes_256_gcm_encrypt_with_iv(&key, &iv, b"aad", b"plaintext").unwrap()
        );
        assert_eq!(
            be.aes_256_gcm_decrypt_with_iv(&key, &iv, b"aad", &ct)
                .unwrap(),
            b"plaintext"
        );
        assert!(be
            .aes_256_gcm_decrypt_with_iv(&key, &iv, b"bad", &ct)
            .is_err());
    }
    assert!(be
        .aes_256_gcm_encrypt_with_iv(&[0u8; 32], &[0u8; 16], b"", b"x")
        .is_err());
}

#[test]
fn key_wrap_matches_core_and_detects_tampering() {
    let key = [0x11u8; 32];
    // FIPS mode needs the OS FIPS policy (BCRYPT_PROV_DISPATCH), so it is not exercised here.
    let be = CngBackend::new(false);
    for len in [16, 40] {
        let target: Vec<u8> = (0..len as u8).collect();
        let wrapped = be.aes_key_wrap(&key, &target, false).unwrap();
        assert_eq!(
            wrapped,
            wrap::aes_key_wrap(&key, &target, false).unwrap(),
            "len {len}"
        );
        assert_eq!(
            &be.aes_key_unwrap(&key, &wrapped, false).unwrap()[..],
            &target[..]
        );
        let mut bad = wrapped.clone();
        bad[3] ^= 1;
        assert!(be.aes_key_unwrap(&key, &bad, false).is_err());
    }
    // RFC 3394 §4.6: 256-bit KEK, 256-bit key data.
    let kek: Vec<u8> = (0..32).collect();
    let data = hex("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F");
    assert_eq!(
        CngBackend::new(false)
            .aes_key_wrap(&kek, &data, false)
            .unwrap(),
        hex("28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21")
    );
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
