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
    assert_eq!(
        fs::read(&archive).unwrap()[21],
        0,
        "Stored must remain default"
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
fn explicit_selective_rle_compresses_and_round_trips() {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("runs.bin");
    let archive = directory.path().join("runs.piper");
    let restored = directory.path().join("runs-restored.bin");
    let original = vec![0xA5_u8; 8192];
    fs::write(&input, &original).unwrap();

    let compress = Command::new(env!("CARGO_BIN_EXE_piper"))
        .args([
            "compress",
            input.to_str().unwrap(),
            archive.to_str().unwrap(),
            "--block-size",
            "4096",
            "--mode",
            "selective-rle",
        ])
        .output()
        .unwrap();
    assert!(
        compress.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&compress.stderr)
    );
    let encoded = fs::read(&archive).unwrap();
    assert_eq!(encoded[21], 1);
    assert!(encoded.len() < original.len());

    let decompress = Command::new(env!("CARGO_BIN_EXE_piper"))
        .args([
            "decompress",
            archive.to_str().unwrap(),
            restored.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(decompress.status.success());
    assert_eq!(fs::read(restored).unwrap(), original);
}

#[test]
fn explicit_scout_rle_compresses_and_round_trips() {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("runs.bin");
    let archive = directory.path().join("runs-scout.piper");
    let restored = directory.path().join("runs-scout-restored.bin");
    let original = vec![0x5a_u8; 8192];
    fs::write(&input, &original).unwrap();

    let compress = Command::new(env!("CARGO_BIN_EXE_piper"))
        .args([
            "compress",
            input.to_str().unwrap(),
            archive.to_str().unwrap(),
            "--block-size",
            "4096",
            "--mode",
            "scout-rle",
        ])
        .output()
        .unwrap();
    assert!(
        compress.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&compress.stderr)
    );
    let encoded = fs::read(&archive).unwrap();
    assert_eq!(encoded[21], 1);
    assert!(encoded.len() < original.len());

    let decompress = Command::new(env!("CARGO_BIN_EXE_piper"))
        .args([
            "decompress",
            archive.to_str().unwrap(),
            restored.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(decompress.status.success());
    assert_eq!(fs::read(restored).unwrap(), original);
}

#[test]
fn explicit_packet_savings_rle_compresses_and_round_trips() {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("page-slack.bin");
    let archive = directory.path().join("page-slack.piper");
    let restored = directory.path().join("page-slack-restored.bin");
    let mut original = (0..1_048_576_usize)
        .map(|index| u8::try_from(index & 1).unwrap() + 1)
        .collect::<Vec<_>>();
    for page in original.chunks_exact_mut(4096) {
        page[4096 - 256..].fill(0);
    }
    fs::write(&input, &original).unwrap();

    let compress = Command::new(env!("CARGO_BIN_EXE_piper"))
        .args([
            "compress",
            input.to_str().unwrap(),
            archive.to_str().unwrap(),
            "--mode",
            "packet-savings-rle",
        ])
        .output()
        .unwrap();
    assert!(
        compress.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&compress.stderr)
    );
    let encoded = fs::read(&archive).unwrap();
    assert_eq!(encoded[21], 1);
    assert!(encoded.len() < original.len());

    let decompress = Command::new(env!("CARGO_BIN_EXE_piper"))
        .args([
            "decompress",
            archive.to_str().unwrap(),
            restored.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(decompress.status.success());
    assert_eq!(fs::read(restored).unwrap(), original);
}

fn repeated_phrases() -> Vec<u8> {
    b"selective lz keeps repeated phrases small; "
        .iter()
        .copied()
        .cycle()
        .take(8192)
        .collect()
}

#[test]
fn explicit_selective_lz_compresses_and_round_trips() {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("phrases.bin");
    let archive = directory.path().join("phrases.piper");
    let restored = directory.path().join("phrases-restored.bin");
    let original = repeated_phrases();
    fs::write(&input, &original).unwrap();

    let compress = Command::new(env!("CARGO_BIN_EXE_piper"))
        .args([
            "compress",
            input.to_str().unwrap(),
            archive.to_str().unwrap(),
            "--block-size",
            "4096",
            "--mode",
            "selective-lz",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        compress.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&compress.stderr)
    );
    let encoded = fs::read(&archive).unwrap();
    assert_eq!(encoded[21], 2);
    assert!(encoded.len() < original.len());
    let compress_json: serde_json::Value = serde_json::from_slice(&compress.stdout).unwrap();
    assert_eq!(compress_json["operation"], "compress");
    assert_eq!(compress_json["original_bytes"], original.len());

    let verify = Command::new(env!("CARGO_BIN_EXE_piper"))
        .args(["verify", archive.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(verify.status.success());
    let verify_json: serde_json::Value = serde_json::from_slice(&verify.stdout).unwrap();
    assert_eq!(verify_json["operation"], "verify");
    assert_eq!(verify_json["verified"], true);
    assert_eq!(verify_json["original_bytes"], original.len());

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
    let decompress_json: serde_json::Value = serde_json::from_slice(&decompress.stdout).unwrap();
    assert_eq!(decompress_json["operation"], "decompress");
    assert_eq!(decompress_json["original_bytes"], original.len());
    // The compress digest covers the input as read; the other two cover what the
    // archive decodes to, so all three agree only on a lossless round trip.
    assert_eq!(compress_json["sha256"], verify_json["sha256"]);
    assert_eq!(compress_json["sha256"], decompress_json["sha256"]);
    assert_eq!(fs::read(restored).unwrap(), original);
}

#[test]
fn corrupt_selective_lz_payload_fails_without_replacing_destination() {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("phrases.bin");
    let archive = directory.path().join("phrases.piper");
    let restored = directory.path().join("phrases-restored.bin");
    fs::write(&input, repeated_phrases()).unwrap();

    let compress = Command::new(env!("CARGO_BIN_EXE_piper"))
        .args([
            "compress",
            input.to_str().unwrap(),
            archive.to_str().unwrap(),
            "--block-size",
            "4096",
            "--mode",
            "selective-lz",
        ])
        .output()
        .unwrap();
    assert!(compress.status.success());
    let mut encoded = fs::read(&archive).unwrap();
    assert_eq!(encoded[21], 2);
    // Byte 32 is the first token of the block. With its literal count cleared
    // the sequence must open with a match, and there is no history to match.
    encoded[32] &= 0x0f;
    fs::write(&archive, &encoded).unwrap();
    fs::write(&restored, b"previous contents").unwrap();

    let result = Command::new(env!("CARGO_BIN_EXE_piper"))
        .args([
            "decompress",
            archive.to_str().unwrap(),
            restored.to_str().unwrap(),
            "--force",
        ])
        .output()
        .unwrap();

    assert!(!result.status.success());
    assert_eq!(fs::read(&restored).unwrap(), b"previous contents");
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
