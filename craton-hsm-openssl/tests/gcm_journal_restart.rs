// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Craton Software Company
//! The persistent GCM journal is process-global and installs once, so a real
//! restart needs a real second process: the parent test re-runs this binary.

use craton_hsm::crypto::backend::CryptoBackend;
use craton_hsm_openssl::OpenSslBackend;
use std::process::Command;

const PATH_ENV: &str = "CRATON_TEST_GCM_JOURNAL";

#[test]
#[ignore = "child process of journal_survives_process_restart"]
fn child_encrypts_with_journal() {
    let path = std::env::var(PATH_ENV).expect("run via journal_survives_process_restart");
    let b = OpenSslBackend::new_with_persistent_gcm_counter(&path).unwrap();
    b.aes_256_gcm_encrypt(&[7u8; 32], b"restart").unwrap();
}

#[test]
fn journal_survives_process_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gcm.journal");
    // First run creates the journal; the second reopens the file the first wrote.
    for run in 1..=2 {
        let out = Command::new(std::env::current_exe().unwrap())
            .args(["child_encrypts_with_journal", "--exact", "--ignored"])
            .env(PATH_ENV, &path)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "run {run} failed:\n{}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}
