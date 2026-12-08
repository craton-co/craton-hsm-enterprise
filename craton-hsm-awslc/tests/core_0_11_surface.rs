// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Craton Software Company
//! The core 0.11.5 trait surface on AWS-LC, cross-checked against core's
//! software implementations: raw `r || s` ECDSA, P-521, raw ECDH `Z`, GCM
//! with a caller IV and AAD, the OAEP label, and RFC 3394 key wrap.

use craton_hsm::crypto::backend::CryptoBackend;
use craton_hsm::crypto::sign::OaepHash;
use craton_hsm::crypto::{derive, encrypt, keygen, sign, wrap};
use craton_hsm_awslc::AwsLcBackend;

#[test]
fn ecdsa_signatures_are_raw_and_interoperate_with_core() {
    let be = AwsLcBackend::new();
    let (sk, pk) = keygen::generate_ec_p256_key_pair().unwrap();
    let sig = be.ecdsa_p256_sign(sk.as_bytes(), b"msg").unwrap();
    assert_eq!(sig.len(), 64);
    assert!(sign::ecdsa_p256_verify(&pk, b"msg", &sig).unwrap());

    let (sk, pk) = keygen::generate_ec_p384_key_pair().unwrap();
    let sig = sign::ecdsa_p384_sign(sk.as_bytes(), b"msg").unwrap();
    assert!(be.ecdsa_p384_verify(&pk, b"msg", &sig).unwrap());

    let (sk, pk) = be.generate_ec_p521_key_pair().unwrap();
    let sig = be.ecdsa_p521_sign(sk.as_bytes(), b"msg").unwrap();
    assert_eq!(sig.len(), 132);
    assert!(sign::ecdsa_p521_verify(&pk, b"msg", &sig).unwrap());
    let sig = sign::ecdsa_p521_sign(sk.as_bytes(), b"msg").unwrap();
    assert!(be.ecdsa_p521_verify(&pk, b"msg", &sig).unwrap());
    assert!(!be.ecdsa_p521_verify(&pk, b"other", &sig).unwrap());

    let digest = [9u8; 64];
    let sig = be
        .ecdsa_p521_sign_prehashed(sk.as_bytes(), &digest)
        .unwrap();
    assert!(be.ecdsa_p521_verify_prehashed(&pk, &digest, &sig).unwrap());
}

#[test]
fn ecdh_matches_core() {
    let be = AwsLcBackend::new();
    let (a, a_pub) = keygen::generate_ec_p521_key_pair().unwrap();
    let (b, b_pub) = keygen::generate_ec_p521_key_pair().unwrap();
    assert_eq!(
        be.ecdh_p521_shared_secret(a.as_bytes(), &b_pub)
            .unwrap()
            .as_bytes(),
        derive::ecdh_p521_shared_secret(a.as_bytes(), &b_pub)
            .unwrap()
            .as_bytes()
    );
    let (c, _) = keygen::generate_ec_p256_key_pair().unwrap();
    let (_, d_pub) = keygen::generate_ec_p256_key_pair().unwrap();
    assert_eq!(
        be.ecdh_p256_shared_secret(c.as_bytes(), &d_pub)
            .unwrap()
            .as_bytes(),
        derive::ecdh_p256_shared_secret(c.as_bytes(), &d_pub)
            .unwrap()
            .as_bytes()
    );
    // Both parties of the HKDF-based derivation agree.
    assert_eq!(
        be.ecdh_p521(a.as_bytes(), &b_pub, Some(32))
            .unwrap()
            .as_bytes(),
        be.ecdh_p521(b.as_bytes(), &a_pub, Some(32))
            .unwrap()
            .as_bytes()
    );
}

#[test]
fn gcm_with_iv_and_aad_matches_core() {
    let be = AwsLcBackend::new();
    let iv = [3u8; 12];
    // Core 0.11.5 takes 256-bit GCM keys only.
    for len in [32] {
        let key = vec![0x5Au8; len];
        let ct = be
            .aes_256_gcm_encrypt_with_iv(&key, &iv, b"aad", b"pt")
            .unwrap();
        assert_eq!(
            ct,
            encrypt::aes_256_gcm_encrypt_with_iv(&key, &iv, b"aad", b"pt").unwrap()
        );
        assert_eq!(
            be.aes_256_gcm_decrypt_with_iv(&key, &iv, b"aad", &ct)
                .unwrap(),
            b"pt"
        );
        assert!(be
            .aes_256_gcm_decrypt_with_iv(&key, &iv, b"x", &ct)
            .is_err());
    }
}

#[test]
fn oaep_label_is_bound() {
    use rsa::pkcs8::EncodePrivateKey;
    use rsa::traits::PublicKeyParts;
    let k = rsa::RsaPrivateKey::new(&mut rand::thread_rng(), 2048).unwrap();
    let der = k.to_pkcs8_der().unwrap();
    let be = AwsLcBackend::new();
    let ct = be
        .rsa_oaep_encrypt(
            &k.n().to_bytes_be(),
            &k.e().to_bytes_be(),
            b"pt",
            OaepHash::Sha256,
            b"L",
        )
        .unwrap();
    assert_eq!(
        be.rsa_oaep_decrypt(der.as_bytes(), &ct, OaepHash::Sha256, b"L")
            .unwrap(),
        b"pt"
    );
    assert!(be
        .rsa_oaep_decrypt(der.as_bytes(), &ct, OaepHash::Sha256, b"")
        .is_err());
}

#[test]
fn key_wrap_matches_core() {
    let be = AwsLcBackend::new();
    let kek = [0x11u8; 32];
    for len in [16, 40] {
        let target: Vec<u8> = (0..len as u8).collect();
        let w = be.aes_key_wrap(&kek, &target, false).unwrap();
        assert_eq!(w, wrap::aes_key_wrap(&kek, &target, false).unwrap());
        assert_eq!(
            &be.aes_key_unwrap(&kek, &w, false).unwrap()[..],
            &target[..]
        );
    }
}
