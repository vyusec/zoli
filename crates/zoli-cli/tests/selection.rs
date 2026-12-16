//! CLI `zoli select`: selection accounting, audit and exit codes.
#![allow(clippy::unwrap_used)]
mod support;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use support::*;

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}
fn stored_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in files {
        let offset = out.len() as u32;
        let crc = crc32(data);
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&((3u16 << 8) | 20).to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&(0o100644u32 << 16).to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_offset = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn wheel(name: &str, version: &str, metadata_extra: &str) -> Vec<u8> {
    let dist_info = format!("{name}-{version}.dist-info");
    let metadata =
        format!("Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n{metadata_extra}");
    let files: Vec<(String, Vec<u8>)> = vec![
        (format!("{name}/__init__.py"), b"x = 1\n".to_vec()),
        (format!("{dist_info}/METADATA"), metadata.into_bytes()),
        (
            format!("{dist_info}/WHEEL"),
            b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n".to_vec(),
        ),
    ];
    let mut record = String::new();
    for (path, data) in &files {
        record.push_str(&format!(
            "{path},sha256={},{}\n",
            URL_SAFE_NO_PAD.encode(Sha256::digest(data)),
            data.len()
        ));
    }
    record.push_str(&format!("{dist_info}/RECORD,,\n"));
    let mut files = files;
    files.push((format!("{dist_info}/RECORD"), record.into_bytes()));
    let refs: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(n, d)| (n.as_str(), d.as_slice()))
        .collect();
    stored_zip(&refs)
}

fn write_wheel(dir: &std::path::Path, name: &str, version: &str, extra: &str) -> (String, String) {
    let bytes = wheel(name, version, extra);
    let filename = format!("{name}-{version}-py3-none-any.whl");
    let path = dir.join(&filename);
    std::fs::write(&path, &bytes).unwrap();
    (
        path.to_str().unwrap().to_owned(),
        hex::encode(Sha256::digest(&bytes)),
    )
}

const TARGET: &[&str] = &[
    "--python-full-version",
    "3.12.4",
    "--sys-platform",
    "linux",
    "--platform-machine",
    "x86_64",
    "--platform-tag",
    "manylinux_2_17_x86_64",
];

#[test]
fn select_proves_complete_selection_and_audits() {
    let home = tempfile::tempdir().unwrap();
    let (app, app_hash) = write_wheel(
        home.path(),
        "app",
        "1.0",
        "Requires-Python: >=3.9\nProvides-Extra: test\nRequires-Dist: lib>=2; extra == 'test'\nRequires-Dist: core>=1\n",
    );
    let (lib, lib_hash) = write_wheel(home.path(), "lib", "2.5", "");
    let (core, core_hash) = write_wheel(home.path(), "core", "1.0", "");
    let requirements = home.path().join("requirements.txt");
    std::fs::write(
        &requirements,
        format!(
            "app==1.0 --hash=sha256:{app_hash}\nlib==2.5 --hash=sha256:{lib_hash}\ncore==1.0 --hash=sha256:{core_hash}\n"
        ),
    )
    .unwrap();
    let mut args = vec!["--json", "select"];
    args.extend(TARGET);
    args.extend([
        "--root",
        "app[test]",
        "--requirements",
        requirements.to_str().unwrap(),
        &app,
        &lib,
        &core,
    ]);
    let report = result(command(home.path(), &args), 0);
    assert_eq!(report["scope"], "python_selection_only");
    assert_eq!(report["selection"]["complete"], true);
    assert_eq!(report["decision"]["action"], "allow");
    assert_eq!(report["selection"]["edges"].as_array().unwrap().len(), 2);
    let audit = std::fs::read_to_string(home.path().join("log/audit.jsonl")).unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(audit.trim()).unwrap(),
        report
    );

    // Without the extra, lib is an extra distribution: incomplete (12).
    let mut args = vec!["--json", "select"];
    args.extend(TARGET);
    args.extend(["--root", "app", &app, &lib, &core]);
    let report = result(command(home.path(), &args), 12);
    assert_eq!(report["selection"]["complete"], false);
    assert!(
        report["selection"]["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["kind"] == "extra_distribution")
    );

    // A missing dependency refuses completion too.
    let mut args = vec!["--json", "select"];
    args.extend(TARGET);
    args.extend(["--root", "app[test]", &app, &core]);
    let report = result(command(home.path(), &args), 12);
    assert!(
        report["selection"]["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["kind"] == "missing_dependency")
    );
}

#[test]
fn select_rejects_bad_pins_and_sdist() {
    let home = tempfile::tempdir().unwrap();
    let (app, _hash) = write_wheel(home.path(), "app", "1.0", "");
    let requirements = home.path().join("requirements.txt");
    std::fs::write(
        &requirements,
        format!("app==1.0 --hash=sha256:{}\n", "0".repeat(64)),
    )
    .unwrap();
    let mut args = vec!["--json", "select"];
    args.extend(TARGET);
    args.extend(["--requirements", requirements.to_str().unwrap(), &app]);
    let report = result(command(home.path(), &args), 12);
    assert!(
        report["selection"]["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["kind"] == "pinned_hash_mismatch")
    );
    let sdist = home.path().join("app-1.0.tar.gz");
    std::fs::write(&sdist, b"nope").unwrap();
    let mut args = vec!["--json", "select"];
    args.extend(TARGET);
    args.push(sdist.to_str().unwrap());
    assert_eq!(command(home.path(), &args).status.code(), Some(2));
}
