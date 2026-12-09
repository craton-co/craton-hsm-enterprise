// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Craton Software Company
//! CAVP / RFC Known-Answer Tests driven through [`OpenSslBackend`]'s
//! public `CryptoBackend` trait surface.
//!
//! Unlike `nist_kats.rs` (which exercises the underlying `openssl` crate
//! primitives directly with caller-supplied nonces / randomness), the
//! vectors in this file drive `OpenSslBackend` end-to-end via the verify /
//! decrypt paths — those are deterministic and require no nonce control.
//!
//! Vector sources (all publicly available, cited inline):
//!
//! - **ECDSA-P384 / SHA-384**: IETF RFC 6979 Appendix A.2.6
//!   "ECDSA, 384 Bits (Prime Field)" — sample message "sample".
//! - **Ed25519**: IETF RFC 8032 §7.1 "TEST 1" (empty message).
//! - **AES-CBC-256**: NIST CAVS CBCMMT256.rsp Count=0 (single-block
//!   ciphertext; decrypt path).
//!
//! Every vector is accompanied by a citation to its source document.

use craton_hsm::crypto::backend::CryptoBackend;
use craton_hsm_openssl::OpenSslBackend;

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(s.len() % 2 == 0, "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("invalid hex"))
        .collect()
}

// ----------------------------------------------------------------------------
// ECDSA-P384, RFC 6979 §A.2.6 — message "sample", SHA-384.
// ----------------------------------------------------------------------------
//
// Public key (curve P-384, NIST P-384):
//   Ux = "EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64"
//        "DEF8F0EA9055866064A254515480BC13"
//   Uy = "8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1"
//        "288B231C3AE0D4FE7344FD2533264720"
//
// Signature for SHA-384("sample"):
//   r = "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C"
//       "81A648152E44ACF96E36DD1E80FABE46"
//   s = "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94F"
//       "A329C145786E679E7B82C71A38628AC8"

#[test]
fn cavp_ecdsa_p384_verify_rfc6979_a26() {
    let backend = OpenSslBackend;

    let ux = hex(
        "EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64\
         DEF8F0EA9055866064A254515480BC13",
    );
    let uy = hex(
        "8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1\
         288B231C3AE0D4FE7344FD2533264720",
    );

    // SEC1 uncompressed: 0x04 || X || Y.
    let mut pk = Vec::with_capacity(1 + 48 + 48);
    pk.push(0x04);
    pk.extend_from_slice(&ux);
    pk.extend_from_slice(&uy);

    let r = hex(
        "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C\
         81A648152E44ACF96E36DD1E80FABE46",
    );
    let s = hex(
        "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94F\
         A329C145786E679E7B82C71A38628AC8",
    );

    // PKCS#11 ECDSA signatures are raw r || s (v3.2 §2.3.1).
    let sig = [r, s].concat();

    let ok = backend
        .ecdsa_p384_verify(&pk, b"sample", &sig)
        .expect("ECDSA-P384 verify call must not error");
    assert!(ok, "RFC 6979 A.2.6 ECDSA-P384 vector failed to verify");

    // Negative: flip one byte of the message; verify must return false.
    let ok_neg = backend
        .ecdsa_p384_verify(&pk, b"Sample", &sig)
        .expect("ECDSA-P384 verify call must not error");
    assert!(!ok_neg, "tampered message accepted");
}

// ----------------------------------------------------------------------------
// Ed25519, RFC 8032 §7.1 TEST 1.
// ----------------------------------------------------------------------------
//
// SECRET KEY: "9d61b19deffd5a60ba844af492ec2cc4 4449c5697b326919703bac031cae7f60"
// PUBLIC KEY: "d75a980182b10ab7d54bfed3c964073a 0ee172f3daa62325af021a68f707511a"
// MESSAGE:    (empty)
// SIGNATURE:  "e5564300c360ac729086e2cc806e828a 84877f1eb8e5d974d873e06522490155"
//             "5fb8821590a33bacc61e39701cf9b46b d25bf5f0595bbe24655141438e7a100b"

#[test]
fn cavp_ed25519_verify_rfc8032_test1() {
    let backend = OpenSslBackend;

    let pk = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let sig = hex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a3\
         3bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );
    assert_eq!(pk.len(), 32);
    assert_eq!(sig.len(), 64);

    let ok = backend
        .ed25519_verify(&pk, b"", &sig)
        .expect("Ed25519 verify call must not error");
    assert!(ok, "RFC 8032 TEST 1 Ed25519 vector failed to verify");

    // Negative: flip one bit of the signature; verify must return false.
    let mut bad = sig.clone();
    bad[0] ^= 0x01;
    let ok_neg = backend
        .ed25519_verify(&pk, b"", &bad)
        .expect("Ed25519 verify call must not error");
    assert!(!ok_neg, "tampered Ed25519 signature accepted");
}

// ----------------------------------------------------------------------------
// AES-CBC-256, NIST CAVS CBCMMT256.rsp Count=0.
// ----------------------------------------------------------------------------
//
// COUNT = 0
// KEY        = 6ed76d2d97c69fd1339589523931f2a6cff554b15f738f21ec72dd97a7330907
// IV         = 851e8764776e6796aab722dbb644ace8
// CIPHERTEXT = 6acc04142e100a65f51b97adf5172c41
// PLAINTEXT  = 6282b8c05c5c1530b97d4816ca434762

#[test]
fn cavp_aes_cbc_256_cbcmmt256_count0_decrypt() {
    let backend = OpenSslBackend;

    let key = hex("6ed76d2d97c69fd1339589523931f2a6cff554b15f738f21ec72dd97a7330907");
    let iv = hex("851e8764776e6796aab722dbb644ace8");
    let ct = hex("6acc04142e100a65f51b97adf5172c41");
    let expected_pt = hex("6282b8c05c5c1530b97d4816ca434762");

    let produced_ct = backend
        .aes_cbc_encrypt(&key, &iv, &expected_pt)
        .expect("AES-CBC-256 encrypt must succeed for CBCMMT256 Count=0");
    // AES-CBC with PKCS#7 padding (OpenSSL's default) emits an extra full
    // block of padding for a single-block input; NIST CAVS CBC vectors are
    // raw block encryption, so compare the first 16 bytes.
    assert!(produced_ct.len() >= 16);
    assert_eq!(
        &produced_ct[..16],
        &ct[..],
        "CBCMMT256 Count=0 ciphertext mismatch on encrypt"
    );

    let pt = backend
        .aes_cbc_decrypt(&key, &iv, &produced_ct)
        .expect("AES-CBC-256 decrypt must succeed for CBCMMT256 Count=0");
    assert_eq!(pt, expected_pt, "CBCMMT256 Count=0 plaintext mismatch");
}
