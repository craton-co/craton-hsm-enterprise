// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Craton Software Company
//! Certification test runner.
//!
//! Provides known-answer test (KAT) suites for FIPS 140-3 certification
//! testing. Each suite exercises a crypto backend against NIST-published
//! test vectors and returns structured [`TestResult`] records suitable for
//! CMVP evidence packaging.

use crate::acvp::{
    sec1_uncompressed, CAVP_AES256_GCM_CT, CAVP_AES256_GCM_IV, CAVP_AES256_GCM_KEY,
    CAVP_AES256_GCM_PT, CAVP_AES256_GCM_TAG, CAVP_ECDSA_P256_MSG, CAVP_ECDSA_P256_QX,
    CAVP_ECDSA_P256_QY, CAVP_ECDSA_P256_R, CAVP_ECDSA_P256_S, CAVP_ECDSA_P384_MSG,
    CAVP_ECDSA_P384_QX, CAVP_ECDSA_P384_QY, CAVP_ECDSA_P384_R, CAVP_ECDSA_P384_S,
};
use crate::approved_mode::{
    check_mechanism_approved, default_fips_config, ApprovedModeConfig, ApprovedModeRejection,
};
use crate::approved_mode_wrapper::rsa_pkcs8_modulus;
use crate::cmvp::{package_test_evidence, CmvpConfig, TestResult};
use crate::error::CertResult;
#[allow(unused_imports)]
use crate::hex_util::{hex_decode, hex_encode, short_hex};
use aws_lc_rs::hmac as awslc_hmac;
use craton_hsm::crypto::backend::CryptoBackend;
use craton_hsm::crypto::sign::HashAlg;
use craton_hsm::pkcs11_abi::constants::{CKM_SHA256, CKM_SHA384, CKM_SHA512};
use std::path::Path;

/// Names of every primitive that [`run_all_kats`] exercises. Used by
/// [`approved_mode_preflight`] to assert that the configured approved-mode
/// policy actually permits everything the harness is about to test —
/// otherwise the KATs could "pass" by side-effect even though the policy
/// would reject the very same call at runtime.
const KAT_MECHANISMS: &[&str] = &[
    "SHA-256",
    "SHA-384",
    "SHA-512",
    "AES-256",
    "HMAC-SHA256",
    "RSA-2048",
    "RSA-3072",
    "ECDSA-P256",
    "ECDSA-P384",
];

/// Pre-flight check that every mechanism the KAT runner is about to
/// exercise is permitted by `config`. Returns a `TestResult` for each
/// mechanism, with `passed = true` iff [`check_mechanism_approved`] returns
/// `Ok(())` for that mechanism.
///
/// This is the in-crate wiring of [`check_mechanism_approved`] mentioned
/// in that function's documentation — it gives the certified crate a
/// concrete callsite for the policy gate even before any backend has
/// integrated it.
///
/// Note that `HMAC-SHA256` is intentionally absent from the standard
/// classifier (the [`crate::approved_mode::Mechanism`] enum does not
/// model HMAC variants), so the preflight tolerates an
/// [`ApprovedModeRejection::UnknownAlgorithm`] response for that name and
/// reports it as a `pass` with a note rather than a failure — but every
/// classified mechanism must be `NotApproved`-free.
pub fn approved_mode_preflight(config: &ApprovedModeConfig) -> Vec<TestResult> {
    KAT_MECHANISMS
        .iter()
        .map(|m| match check_mechanism_approved(m, config) {
            Ok(()) => pass(
                format!("approved-mode preflight: {m}"),
                "mechanism is permitted by the active FIPS policy".to_string(),
            ),
            Err(ApprovedModeRejection::UnknownAlgorithm { .. }) => pass(
                format!("approved-mode preflight: {m}"),
                "mechanism not modelled by the classifier; treated as a non-blocking notice"
                    .to_string(),
            ),
            Err(ApprovedModeRejection::NotApproved { mechanism }) => fail(
                format!("approved-mode preflight: {m}"),
                format!("mechanism {mechanism} is NOT approved under the active FIPS policy"),
            ),
        })
        .collect()
}

// ---------------------------------------------------------------------------
// NIST / RFC vectors
// ---------------------------------------------------------------------------

/// NIST test vector: SHA-256("abc")
const SHA256_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
/// NIST test vector: SHA-384("abc")
const SHA384_ABC: &str = "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7";
/// NIST test vector: SHA-512("abc")
const SHA512_ABC: &str = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";

// HMAC-SHA256 known-answer test vectors from RFC 4231.
/// RFC 4231 Test Case 1: key = 0x0b*20, msg = "Hi There"
const HMAC256_TC1_KEY: [u8; 20] = [0x0bu8; 20];
const HMAC256_TC1_MSG: &[u8] = b"Hi There";
const HMAC256_TC1_MAC: &str = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";

// Fixed RSA-2048 / SHA-256 PKCS#1 v1.5 signature KAT. The PKCS#8 key and the
// expected signature over `RSA_KAT_MSG` were produced once with OpenSSL 3
// (`openssl genpkey` + `openssl dgst -sha256 -sign`), an implementation
// independent of the backend under test. PKCS#1 v1.5 is deterministic, so the
// backend must reproduce these bytes exactly. Test-only key, not a CSP.
pub(crate) const RSA_KAT_PKCS8_HEX: &str = concat!(
    "308204bc020100300d06092a864886f70d0101010500048204a6308204a20201",
    "000282010100b8b773fb2679b140e1c444c80bd2d2b6e95f9b91facab259a150",
    "13f0e7409fcd369bf16623703ef5f471240b6bc04bb9bc6c0a6bbade40d30e38",
    "bc490d69808df692272654b98399ae35d097abad1906a4e08eec6f32e036191c",
    "18c0433026412a6dbc16fa10b2a874f08088e03992ced513693f278265128403",
    "d04ccf629af0d5819473ed1117102d8988551719b4b1a15756a5ecc6400d4bd8",
    "350dfa2c64c6259725be60f78470c4b87d23370172067f0cb2fe0d10a79cfc3b",
    "546ad8912c9af09e6c838e55d39dd39bb7f4c9f14b6d2f4a6b30c7a6048eba01",
    "aa7933e80050217b8f46f31911c050364d6ba2a37d9899dbb1f6c107185f29b7",
    "231b863c00ed0203010001028201001931d49cfe0b7d34d75678f73c3d9e461a",
    "a0d2cc5f83c43ddb75dbb271286c63863e50f7d87f97e6de578c4e0e7d6516c9",
    "6f87205895b60bd395c380c7568b95517b6fe1978ed23764feac1bf3eba14d39",
    "b1f36ca6622f18d1e5f62e4b3bc70bfe68874e2eff960eca1c7fbbabb1cea76d",
    "82bf4940ef552fe857c8d2a13ad6dd2509cadb742cd7cd815044073aa0dd9090",
    "25fbc162ad3ba09407d0391c27e59a3bed57011f01439b39aacb92b8c8e60c74",
    "64429dc2ed536f6d0f5c55b39b67250552cbd5b651a4e472782ab14960bed772",
    "19860837fda11de0c8f6f8552f4dbcacdae5ff028a17aed2eaa0b081493085cd",
    "52a584498a03ecff6c8c6aad28784102818100ec9411cb262e595181bea10a93",
    "54b8996fac92461b663488f12652e75a8e429e2bd5221570d0e5d678a90db280",
    "47be4c6ec9c366dd25d3daa7012b9b2908e539094f42818f9f655dff0d4a6a03",
    "07ffdb1ab18fea1a66d5c34f173a7be03b3f4bf9abfe4ea324d13c2d8cfb8247",
    "78d9582820c93e9c2c799b49cd4f501b4cd35102818100c7e174e0890497b3ed",
    "a3a15770c7872dff04b9392c0e45f1ef67547a68b7a84448b2aa7eb22a7f336b",
    "6b3e5e1dfa6e115759bb61c2bea0a57ace9c406149f098725374916994dc3800",
    "69bcbe4bb514b195a4ae34d5930137549c603381adc230e68e464fd853f4a7af",
    "f379f91ba7aed9264133271de2dad1de6feae643a354dd02818077ca01b87b7c",
    "bc7d28d4fd75fd63c894e896d8f9e6a5b9b41d66ea537ae6cd94895d4204d93a",
    "ed25cbb2cddcb4579f63d435155be05e67072fc8c7eba8bb78558901390ba14d",
    "746643ded6ef16d9d6137b50ad2e3c70158cef5f339dc5cc3a209e2b187978e2",
    "0b900d0075d961972f7613db860acdc9374a09f48b54647e6201028180247eb7",
    "d65f6e253cc700ff6e75bb18a57f509f791ee024493e4b0193b01708741f49ef",
    "f35e18804d2529d9a35999e60ae8860bbe97ce328ac4578114082f75ec7fc359",
    "1f4bc5d047b15b9d08a9ce104f34617325567196e14163a3f503927448757038",
    "ca4f5754ee6123f57b545f537f768aa50a595c98538567adde092f8349028180",
    "62b0ebe2245b33914070a4a478a95e8c0363364cf566888949c5b1605a985112",
    "1332c87f27d921cb6caf51b5fad3f77a971a98ac8b9c443784a51f232ccbf0da",
    "8d697c2e26c16007ecd17f472ef5479d92e5ba5bdeeca8b73ae7d52a7e041534",
    "883b75c2f358456fadb98c11601e63541975dc15fb607f422c015123d3bca06c",
);
const RSA_KAT_MSG: &[u8] = b"FIPS 140-3 RSA PKCS1v15 KAT message";
const RSA_KAT_SIG_HEX: &str = concat!(
    "11a5480ee1a454774d9b1aa7565e1aa12b8f89c5848a428d0663551f917903b7",
    "3d3527ec2f5af0455bf3832885acaf1ef47e2abfa14631affcfb01f382602835",
    "bdec41db882d27bd273a748e29f0cd7470debb1e0636f00ce5e7cd49f16c76d9",
    "2a2bac245ee0dd2aee9aebb669d5f4f478b910d91115ca81e4fd22012b5d4ff6",
    "9a54acff2aa17d68540a45d2f5521f4f42d5c565c0c17d2236c0cc3641b9724c",
    "35a06f61b881486d4cec521e4a3979706f2d1d18b5c9563161bc6d0fa5ff64f9",
    "102f0224f3a9a3b9330d048919036c73652fe99b1ff9b68b3ca96ad241376915",
    "5651bf3fabf1ff587b0f526c9da4ecad96026eb6f52a8eb54da1aeb580cac0fe",
);

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

#[inline]
fn pass(test_name: impl Into<String>, details: impl Into<String>) -> TestResult {
    TestResult {
        test_name: test_name.into(),
        passed: true,
        details: details.into(),
    }
}

#[inline]
fn fail(test_name: impl Into<String>, details: impl Into<String>) -> TestResult {
    TestResult {
        test_name: test_name.into(),
        passed: false,
        details: details.into(),
    }
}

// ---------------------------------------------------------------------------
// Digest KATs
// ---------------------------------------------------------------------------

/// Run SHA-256, SHA-384, and SHA-512 known-answer tests against the given
/// backend, using the NIST "abc" test vector for each digest algorithm.
pub fn run_digest_kats(backend: &dyn CryptoBackend) -> Vec<TestResult> {
    let input = b"abc";
    let cases = [
        ("SHA-256 KAT", CKM_SHA256, SHA256_ABC),
        ("SHA-384 KAT", CKM_SHA384, SHA384_ABC),
        ("SHA-512 KAT", CKM_SHA512, SHA512_ABC),
    ];

    cases
        .iter()
        .map(|(name, mechanism, expected_hex)| {
            match backend.compute_digest(*mechanism, input) {
                Ok(digest) => {
                    let actual_hex = hex_encode(&digest);
                    if actual_hex == *expected_hex {
                        // Audit V4: details must not leak intermediate hex.
                        // Redact the prefix so an evidence bundle with lax
                        // ACLs cannot be mined for KAT vectors.
                        pass(*name, "digest matches NIST vector".to_string())
                    } else {
                        fail(
                            *name,
                            "digest mismatch (intermediate values redacted per audit V4)"
                                .to_string(),
                        )
                    }
                }
                Err(e) => fail(*name, format!("backend error: {:?}", e)),
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// KAT helpers
// ---------------------------------------------------------------------------

/// Turn a known-answer comparison into a `TestResult`. Details never carry
/// output bytes (audit V4).
fn kat<E: std::fmt::Debug>(name: &str, outcome: Result<bool, E>) -> TestResult {
    match outcome {
        Ok(true) => pass(name, "output matches the known answer"),
        Ok(false) => fail(
            name,
            "output does not match the known answer (values redacted per audit V4)",
        ),
        Err(e) => fail(name, format!("backend error: {:?}", e)),
    }
}

/// `v` with its last bit flipped.
fn flipped(v: &[u8]) -> Vec<u8> {
    let mut v = v.to_vec();
    if let Some(b) = v.last_mut() {
        *b ^= 0x01;
    }
    v
}

// ---------------------------------------------------------------------------
// AES-GCM KAT
// ---------------------------------------------------------------------------

/// AES-256-GCM known-answer tests on NIST CAVP `gcmEncryptExtIV256` Count=0:
/// encrypt with the vector's IV must give exactly `CT || TAG`, decrypt of the
/// vector must give `PT`, and a flipped tag must be rejected.
pub fn run_symmetric_kats(backend: &dyn CryptoBackend) -> Vec<TestResult> {
    let (key, iv) = (CAVP_AES256_GCM_KEY, CAVP_AES256_GCM_IV);
    let expected = [CAVP_AES256_GCM_CT, CAVP_AES256_GCM_TAG].concat();
    let enc = backend.aes_256_gcm_encrypt_with_iv(key, iv, &[], CAVP_AES256_GCM_PT);
    let dec = backend.aes_256_gcm_decrypt_with_iv(key, iv, &[], &expected);
    let tampered = backend.aes_256_gcm_decrypt_with_iv(key, iv, &[], &flipped(&expected));
    vec![
        kat("AES-256-GCM encrypt KAT", enc.map(|c| c == expected)),
        kat(
            "AES-256-GCM decrypt KAT",
            dec.map(|p| p == CAVP_AES256_GCM_PT),
        ),
        kat::<()>("AES-256-GCM tamper detection", Ok(tampered.is_err())),
    ]
}

// ---------------------------------------------------------------------------
// HMAC-SHA256 KAT
// ---------------------------------------------------------------------------

/// Run HMAC-SHA256 known-answer tests using the FIPS-validated `aws-lc-rs`
/// HMAC primitive (the [`CryptoBackend`] trait does not currently expose
/// HMAC). Verifies RFC 4231 Test Case 1 against a fixed expected output.
pub fn run_hmac_kats(_backend: &dyn CryptoBackend) -> Vec<TestResult> {
    let test_name = "HMAC-SHA256 RFC4231 TC1 KAT";
    let key = awslc_hmac::Key::new(awslc_hmac::HMAC_SHA256, &HMAC256_TC1_KEY);
    let tag = awslc_hmac::sign(&key, HMAC256_TC1_MSG);
    let actual = hex_encode(tag.as_ref());
    if actual == HMAC256_TC1_MAC {
        vec![pass(test_name, "MAC matches RFC 4231 vector".to_string())]
    } else {
        vec![fail(
            test_name,
            format!(
                "MAC mismatch (audit V4: intermediate values redacted), expected {}..., got {}...",
                "********", "********"
            ),
        )]
    }
}

// ---------------------------------------------------------------------------
// RSA / ECDSA signature KATs
// ---------------------------------------------------------------------------

/// RSA-2048 PKCS#1 v1.5 SHA-256 known-answer tests with a fixed key: the
/// signature must equal the independently generated vector byte for byte,
/// that vector must verify, and a flipped signature must not.
pub fn run_rsa_signing_kats(backend: &dyn CryptoBackend) -> Vec<TestResult> {
    let key = hex_decode(RSA_KAT_PKCS8_HEX).expect("embedded RSA KAT key is valid hex");
    let expected = hex_decode(RSA_KAT_SIG_HEX).expect("embedded RSA KAT signature is valid hex");
    let modulus = rsa_pkcs8_modulus(&key).expect("embedded RSA KAT key is PKCS#8");
    // DER INTEGER carries a sign byte; CKA_MODULUS (what verify takes) does not.
    let modulus = modulus.strip_prefix(&[0u8]).unwrap_or(modulus);
    let e = [0x01, 0x00, 0x01];
    let h = Some(HashAlg::Sha256);
    let sig = backend.rsa_pkcs1v15_sign(&key, RSA_KAT_MSG, h);
    let pos = backend.rsa_pkcs1v15_verify(modulus, &e, RSA_KAT_MSG, &expected, h);
    let neg = backend.rsa_pkcs1v15_verify(modulus, &e, RSA_KAT_MSG, &flipped(&expected), h);
    vec![
        kat(
            "RSA-2048-PKCS1v15-SHA256 sign KAT",
            sig.map(|s| s == expected),
        ),
        kat("RSA-2048-PKCS1v15-SHA256 verify KAT", pos),
        kat::<()>(
            "RSA-2048-PKCS1v15-SHA256 flipped signature rejected",
            Ok(!matches!(neg, Ok(true))),
        ),
    ]
}

/// ECDSA P-256 / P-384 known-answer tests on the RFC 6979 A.2.5 / A.2.6
/// `"sample"` vectors: the fixed signature must verify and a flipped one
/// must not.
pub fn run_ecdsa_signing_kats(backend: &dyn CryptoBackend) -> Vec<TestResult> {
    let pk256 = sec1_uncompressed(CAVP_ECDSA_P256_QX, CAVP_ECDSA_P256_QY);
    let sig256 = [CAVP_ECDSA_P256_R, CAVP_ECDSA_P256_S].concat();
    let pk384 = sec1_uncompressed(CAVP_ECDSA_P384_QX, CAVP_ECDSA_P384_QY);
    let sig384 = [CAVP_ECDSA_P384_R, CAVP_ECDSA_P384_S].concat();
    let neg256 = backend.ecdsa_p256_verify(&pk256, CAVP_ECDSA_P256_MSG, &flipped(&sig256));
    let neg384 = backend.ecdsa_p384_verify(&pk384, CAVP_ECDSA_P384_MSG, &flipped(&sig384));
    vec![
        kat(
            "ECDSA-P256-SHA256 verify KAT",
            backend.ecdsa_p256_verify(&pk256, CAVP_ECDSA_P256_MSG, &sig256),
        ),
        kat::<()>(
            "ECDSA-P256-SHA256 flipped signature rejected",
            Ok(!matches!(neg256, Ok(true))),
        ),
        kat(
            "ECDSA-P384-SHA384 verify KAT",
            backend.ecdsa_p384_verify(&pk384, CAVP_ECDSA_P384_MSG, &sig384),
        ),
        kat::<()>(
            "ECDSA-P384-SHA384 flipped signature rejected",
            Ok(!matches!(neg384, Ok(true))),
        ),
    ]
}

// ---------------------------------------------------------------------------
// Aggregate runner
// ---------------------------------------------------------------------------

/// Run all known-answer test suites against the given backend using the
/// supplied approved-mode `config`:
/// approved-mode preflight, digest, AES-GCM, HMAC, RSA signing, and ECDSA signing.
///
/// The approved-mode preflight (via [`approved_mode_preflight`] against
/// `config`) is run *first* so a misconfigured policy is surfaced as a
/// failed `TestResult` rather than as a passing KAT with no policy in
/// effect.
///
/// Callers that want the default FIPS configuration should call
/// [`run_all_kats_with_default_config`] instead.
pub fn run_all_kats(backend: &dyn CryptoBackend, config: &ApprovedModeConfig) -> Vec<TestResult> {
    let mut results = approved_mode_preflight(config);
    results.extend(run_digest_kats(backend));
    results.extend(run_symmetric_kats(backend));
    results.extend(run_hmac_kats(backend));
    results.extend(run_rsa_signing_kats(backend));
    results.extend(run_ecdsa_signing_kats(backend));
    results
}

/// Convenience wrapper around [`run_all_kats`] that uses
/// [`default_fips_config`] for the approved-mode preflight. Preserves the
/// pre-refactor call-site signature for existing callers.
pub fn run_all_kats_with_default_config(backend: &dyn CryptoBackend) -> Vec<TestResult> {
    run_all_kats(backend, &default_fips_config())
}

/// Verify that all test results passed.
pub fn verify_all_pass(results: &[TestResult]) -> bool {
    results.iter().all(|r| r.passed)
}

/// Run the full KAT suite against `backend` and write a CMVP evidence package
/// (`manifest.json` + `results.json`) into `output_dir`. Returns the test
/// results so callers can also inspect them in-memory.
///
/// Returns `Err` if `config` is invalid (see [`crate::cmvp::validate_cmvp_config`])
/// or if any file I/O fails. The KATs themselves never fail this function —
/// individual failures are reported via the returned [`TestResult`] vector,
/// which the caller can check with [`verify_all_pass`].
pub fn run_and_package_kats(
    backend: &dyn CryptoBackend,
    config: &CmvpConfig,
    output_dir: &Path,
) -> CertResult<Vec<TestResult>> {
    let results = run_all_kats_with_default_config(backend);
    package_test_evidence(output_dir, config, &results)?;
    Ok(results)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use craton_hsm::crypto::awslc_backend::AwsLcBackend;

    fn backend() -> AwsLcBackend {
        AwsLcBackend
    }

    #[test]
    fn verify_all_pass_with_passing_results() {
        let results = vec![pass("test-1", "ok"), pass("test-2", "ok")];
        assert!(verify_all_pass(&results));
    }

    #[test]
    fn verify_all_pass_with_failure() {
        let results = vec![pass("test-1", "ok"), fail("test-2", "failed")];
        assert!(!verify_all_pass(&results));
    }

    #[test]
    fn verify_all_pass_empty_is_true() {
        assert!(verify_all_pass(&[]));
    }

    #[test]
    fn nist_vectors_are_correct_length() {
        assert_eq!(SHA256_ABC.len(), 64);
        assert_eq!(SHA384_ABC.len(), 96);
        assert_eq!(SHA512_ABC.len(), 128);
    }

    #[test]
    fn digest_kats_pass_with_real_backend() {
        let results = run_digest_kats(&backend());
        assert_eq!(results.len(), 3);
        assert!(verify_all_pass(&results), "{:?}", results);
    }

    #[test]
    fn symmetric_kats_pass_with_real_backend() {
        let results = run_symmetric_kats(&backend());
        assert!(!results.is_empty());
        assert!(verify_all_pass(&results), "{:?}", results);
    }

    #[test]
    fn hmac_kats_pass() {
        let results = run_hmac_kats(&backend());
        assert_eq!(results.len(), 1);
        assert!(results[0].passed);
    }

    #[test]
    fn rsa_signing_kats_pass_with_real_backend() {
        let results = run_rsa_signing_kats(&backend());
        assert!(!results.is_empty());
        for r in &results {
            assert!(r.passed, "{:?}", r);
            // No more "placeholder" details — must contain real description.
            assert!(!r.details.contains("placeholder"));
        }
    }

    #[test]
    fn ecdsa_signing_kats_pass_with_real_backend() {
        let results = run_ecdsa_signing_kats(&backend());
        assert!(!results.is_empty());
        for r in &results {
            assert!(r.passed, "{:?}", r);
            assert!(!r.details.contains("placeholder"));
        }
    }

    #[test]
    fn run_all_kats_returns_full_suite() {
        let results = run_all_kats(&backend(), &default_fips_config());
        // 3 digest + 3 symmetric + 1 hmac + 2 rsa + 2 ecdsa = 11
        assert!(results.len() >= 11);
        assert!(verify_all_pass(&results), "{:?}", results);
    }

    #[test]
    fn run_all_kats_with_default_config_returns_full_suite() {
        let results = run_all_kats_with_default_config(&backend());
        assert!(results.len() >= 11);
        assert!(verify_all_pass(&results), "{:?}", results);
    }

    #[test]
    fn run_all_kats_honours_custom_config_preflight() {
        // Build a config that disallows ECDSA-P256; preflight must mark
        // that mechanism as failed even though the underlying KATs still
        // succeed for the backend.
        let mut config = default_fips_config();
        config.allow_ecdsa_p256 = false;
        let results = run_all_kats(&backend(), &config);
        let preflight_ecdsa = results
            .iter()
            .find(|r| r.test_name.contains("preflight: ECDSA-P256"))
            .expect("ECDSA-P256 preflight entry present");
        assert!(!preflight_ecdsa.passed, "{:?}", preflight_ecdsa);
    }

    #[test]
    fn run_and_package_kats_writes_evidence_files() {
        use crate::cmvp::default_cmvp_config;
        let dir = tempfile::tempdir().unwrap();
        let config = default_cmvp_config();
        let results = run_and_package_kats(&backend(), &config, dir.path()).unwrap();
        assert!(verify_all_pass(&results), "{:?}", results);
        assert!(dir.path().join("manifest.json").exists());
        let results_path = dir.path().join("results.json");
        assert!(results_path.exists());

        // Round-trip the written results.
        let written = std::fs::read_to_string(&results_path).unwrap();
        let parsed: Vec<TestResult> = serde_json::from_str(&written).unwrap();
        assert_eq!(parsed.len(), results.len());
        assert!(parsed.iter().all(|r| r.passed));
    }

    #[test]
    fn run_and_package_kats_rejects_invalid_config() {
        use crate::cmvp::default_cmvp_config;
        let dir = tempfile::tempdir().unwrap();
        let mut config = default_cmvp_config();
        config.fips_level = 9;
        assert!(run_and_package_kats(&backend(), &config, dir.path()).is_err());
    }

    #[test]
    fn test_result_serialization() {
        let result = pass("SHA-256 KAT", "Passed");
        let json = serde_json::to_string(&result).unwrap();
        let parsed: TestResult = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.test_name, "SHA-256 KAT");
        assert!(parsed.passed);
    }
}
