//! End-to-end command-line round-trip and safe-publication tests.

use std::fs;
use std::process::Command;

#[test]
fn command_line_round_trip_and_verify() {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("input.bin");
    let archive = directory.path().join("input.piper");
    let restored = directory.path().join("restored.bin");
    let original: Vec<u8> = (0..50_000)
        .map(|index| u8::try_from(index % 197).unwrap())
        .collect();
    fs::write(&input, &original).unwrap();

    let compress = Command::new(env!("CARGO_BIN_EXE_piper"))
        .args([
            "compress",
            input.to_str().unwrap(),
            archive.to_str().unwrap(),
            "--block-size",
            "4096",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        compress.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&compress.stderr)
    );

    let verify = Command::new(env!("CARGO_BIN_EXE_piper"))
        .args(["verify", archive.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(verify.status.success());
    let verify_json: serde_json::Value = serde_json::from_slice(&verify.stdout).unwrap();
    assert_eq!(verify_json["verified"], true);

    let decompress = Command::new(env!("CARGO_BIN_EXE_piper"))
        .args([
            "decompress",
            archive.to_str().unwrap(),
            restored.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(decompress.status.success());
    assert_eq!(fs::read(restored).unwrap(), original);
}

#[test]
fn failed_decode_does_not_publish_partial_output() {
    let directory = tempfile::tempdir().unwrap();
    let archive = directory.path().join("broken.piper");
    let restored = directory.path().join("restored.bin");
    fs::write(&archive, b"not a piper archive").unwrap();

    let result = Command::new(env!("CARGO_BIN_EXE_piper"))
        .args([
            "decompress",
            archive.to_str().unwrap(),
            restored.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    assert!(!result.status.success());
    assert!(!restored.exists());
}
