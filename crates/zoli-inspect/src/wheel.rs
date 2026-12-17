//! Bounded wheel (ZIP) inspection without extraction or execution.
//!
//! The ZIP reader is hand-rolled on purpose: central and local headers are
//! cross-checked, every entry is hashed while it is decompressed under the
//! configured budgets, and unsupported features (ZIP64, encryption, other
//! compression methods, links, prepended/trailing data) refuse instead of
//! being interpreted by a general-purpose extractor.
use crate::{Finding, Limits, Report, WheelDetails, python};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
};

fn u16_at(bytes: &[u8], at: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        bytes
            .get(at..at + 2)
            .context("truncated ZIP structure")?
            .try_into()
            .map_err(|_| anyhow::anyhow!("truncated ZIP structure"))?,
    ))
}
fn u32_at(bytes: &[u8], at: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(at..at + 4)
            .context("truncated ZIP structure")?
            .try_into()
            .map_err(|_| anyhow::anyhow!("truncated ZIP structure"))?,
    ))
}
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

/// PEP 503 name normalization, matching `Identity::normalize` for PyPI.
pub(crate) fn normalize_name(name: &str) -> String {
    let mut out = String::new();
    let mut separator = false;
    for c in name.chars() {
        if matches!(c, '-' | '_' | '.') {
            separator = true;
        } else {
            if separator && !out.is_empty() {
                out.push('-');
            }
            separator = false;
            out.extend(c.to_lowercase());
        }
    }
    out
}
/// Wheel filename/dist-info escaping: runs of characters other than word
/// characters and `.` become `_` (distribution names also escape `-`).
fn escape_component(value: &str, distribution: bool) -> String {
    let mut out = String::new();
    let mut replaced = false;
    for c in value.chars() {
        let keep = c.is_ascii_alphanumeric() || c == '.' || (!distribution && c == '_');
        if keep {
            out.push(c);
            replaced = false;
        } else if !replaced {
            out.push('_');
            replaced = true;
        }
    }
    out
}

struct Filename {
    distribution: String,
    version: String,
    build: Option<String>,
    python_tags: Vec<String>,
    abi_tags: Vec<String>,
    platform_tags: Vec<String>,
}
fn tag_set(value: &str) -> Result<Vec<String>> {
    let tags: Vec<String> = value.split('.').map(str::to_owned).collect();
    ensure!(
        !tags.is_empty()
            && tags.iter().all(|t| {
                !t.is_empty()
                    && t.len() <= 64
                    && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            }),
        "invalid wheel tag"
    );
    let unique: BTreeSet<_> = tags.iter().collect();
    ensure!(unique.len() == tags.len(), "duplicate wheel tag");
    Ok(tags)
}
fn parse_filename(filename: &str) -> Result<Filename> {
    ensure!(
        filename.len() <= 255
            && !filename.contains(['/', '\\'])
            && filename
                .bytes()
                .all(|b| b.is_ascii() && !b.is_ascii_control()),
        "invalid wheel filename"
    );
    let stem = filename
        .strip_suffix(".whl")
        .context("artifact filename is not a wheel (.whl)")?;
    let parts: Vec<&str> = stem.split('-').collect();
    ensure!(
        parts.len() == 5 || parts.len() == 6,
        "wheel filename must have distribution-version[-build]-python-abi-platform components"
    );
    let (distribution, version, build, tags) = if parts.len() == 6 {
        (parts[0], parts[1], Some(parts[2].to_owned()), &parts[3..])
    } else {
        (parts[0], parts[1], None, &parts[2..])
    };
    ensure!(
        !distribution.is_empty()
            && distribution
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.'))
            && distribution
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphanumeric()),
        "invalid wheel distribution component"
    );
    ensure!(
        !version.is_empty()
            && version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'!'))
            && version.bytes().next().is_some_and(|b| b.is_ascii_digit()),
        "invalid wheel version component"
    );
    if let Some(build) = &build {
        ensure!(
            build.bytes().next().is_some_and(|b| b.is_ascii_digit())
                && build
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_'),
            "wheel build tag must start with a digit"
        );
    }
    Ok(Filename {
        distribution: distribution.to_owned(),
        version: version.to_owned(),
        build,
        python_tags: tag_set(tags[0])?,
        abi_tags: tag_set(tags[1])?,
        platform_tags: tag_set(tags[2])?,
    })
}

struct Entry {
    name: String,
    directory: bool,
    /// First bytes of every entry (retained or not) for magic checks, so
    /// disguising an executable/archive behind a data extension cannot
    /// bypass the opaque-content refusal.
    prefix: Vec<u8>,
    data: Vec<u8>,
    sha256: [u8; 32],
    size: u64,
    retained: bool,
}
fn safe_path(name: &str) -> bool {
    !name.is_empty()
        && name.len() < 1024
        && !name.starts_with('/')
        && !name.contains(['\\', ':'])
        && !name.chars().any(char::is_control)
        && name.trim_end_matches('/').split('/').all(|p| {
            // Trailing dots/spaces and reserved device names are stripped
            // or special on Windows, so the installed path would differ
            // from the inspected one.
            let stem = p.split('.').next().unwrap_or(p).to_ascii_uppercase();
            !p.is_empty()
                && p != "."
                && p != ".."
                && !p.ends_with(['.', ' '])
                && !matches!(
                    stem.as_str(),
                    "CON"
                        | "PRN"
                        | "AUX"
                        | "NUL"
                        | "COM1"
                        | "COM2"
                        | "COM3"
                        | "COM4"
                        | "COM5"
                        | "COM6"
                        | "COM7"
                        | "COM8"
                        | "COM9"
                        | "LPT1"
                        | "LPT2"
                        | "LPT3"
                        | "LPT4"
                        | "LPT5"
                        | "LPT6"
                        | "LPT7"
                        | "LPT8"
                        | "LPT9"
                )
        })
}
fn retain(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".py")
        || lower.ends_with(".pyw")
        || lower.ends_with(".pth")
        || lower.ends_with(".dist-info/metadata")
        || lower.ends_with(".dist-info/wheel")
        || lower.ends_with(".dist-info/record")
        || lower.ends_with(".dist-info/entry_points.txt")
        || lower.contains(".data/scripts/")
}

fn read_entries(bytes: &[u8], limits: &Limits, report: &mut Report) -> Result<Vec<Entry>> {
    ensure!(
        bytes.len() <= limits.max_artifact_bytes,
        "compressed byte limit exceeded"
    );
    ensure!(bytes.len() >= 22, "wheel is too small to be a ZIP archive");
    // End of central directory: the last record, with an exact comment fit.
    let search_from = bytes.len().saturating_sub(22 + 65_535);
    let mut eocd = None;
    for at in (search_from..=bytes.len() - 22).rev() {
        if &bytes[at..at + 4] == b"PK\x05\x06"
            && at + 22 + usize::from(u16_at(bytes, at + 20)?) == bytes.len()
        {
            eocd = Some(at);
            break;
        }
    }
    let eocd = eocd.context("ZIP end-of-central-directory not found or trailing data present")?;
    ensure!(
        u16_at(bytes, eocd + 4)? == 0 && u16_at(bytes, eocd + 6)? == 0,
        "multi-disk ZIP archives are unsupported"
    );
    let count = usize::from(u16_at(bytes, eocd + 10)?);
    ensure!(
        count == usize::from(u16_at(bytes, eocd + 8)?) && count != 0xffff,
        "ZIP64 archives are unsupported"
    );
    ensure!(
        count <= limits.max_files,
        "archive entry count limit exceeded"
    );
    let cd_size = u32_at(bytes, eocd + 12)? as usize;
    let cd_offset = u32_at(bytes, eocd + 16)? as usize;
    ensure!(
        cd_size != 0xffff_ffff && cd_offset != 0xffff_ffff,
        "ZIP64 archives are unsupported"
    );
    ensure!(
        cd_offset.checked_add(cd_size) == Some(eocd),
        "ZIP central directory does not end where the archive ends"
    );

    struct Central {
        name: String,
        flags: u16,
        method: u16,
        crc: u32,
        compressed: usize,
        expanded: usize,
        local_offset: usize,
        external_attrs: u32,
        version_made_by: u16,
    }
    let mut centrals = Vec::new();
    let mut at = cd_offset;
    for _ in 0..count {
        ensure!(
            bytes.get(at..at + 4) == Some(b"PK\x01\x02".as_slice()),
            "invalid ZIP central directory entry"
        );
        let name_len = usize::from(u16_at(bytes, at + 28)?);
        let extra_len = usize::from(u16_at(bytes, at + 30)?);
        let comment_len = usize::from(u16_at(bytes, at + 32)?);
        ensure!(
            u16_at(bytes, at + 34)? == 0,
            "multi-disk ZIP archives are unsupported"
        );
        let compressed = u32_at(bytes, at + 20)?;
        let expanded = u32_at(bytes, at + 24)?;
        let local_offset = u32_at(bytes, at + 42)?;
        ensure!(
            compressed != 0xffff_ffff && expanded != 0xffff_ffff && local_offset != 0xffff_ffff,
            "ZIP64 archives are unsupported"
        );
        let name_bytes = bytes
            .get(at + 46..at + 46 + name_len)
            .context("truncated ZIP central directory name")?;
        ensure!(
            name_bytes.is_ascii(),
            "non-ASCII ZIP entry names are unsupported"
        );
        let name = std::str::from_utf8(name_bytes)
            .context("ZIP entry name is not UTF-8")?
            .to_owned();
        centrals.push(Central {
            name,
            flags: u16_at(bytes, at + 8)?,
            method: u16_at(bytes, at + 10)?,
            crc: u32_at(bytes, at + 16)?,
            compressed: compressed as usize,
            expanded: expanded as usize,
            local_offset: local_offset as usize,
            external_attrs: u32_at(bytes, at + 38)?,
            version_made_by: u16_at(bytes, at + 4)?,
        });
        at += 46 + name_len + extra_len + comment_len;
        ensure!(at <= eocd, "ZIP central directory overruns the archive");
    }
    ensure!(at == eocd, "ZIP central directory size mismatch");

    let mut entries = Vec::new();
    let mut names = BTreeSet::new();
    let mut occupied: Vec<(usize, usize)> = Vec::new();
    for central in centrals {
        report.entries += 1;
        ensure!(safe_path(&central.name), "unsafe archive path");
        ensure!(
            names.insert(central.name.to_ascii_lowercase()),
            "duplicate archive path"
        );
        ensure!(
            central.flags & 0x1 == 0,
            "encrypted ZIP entries are unsupported"
        );
        ensure!(central.flags & !0x0808 == 0, "unsupported ZIP entry flags");
        ensure!(
            matches!(central.method, 0 | 8),
            "unsupported ZIP compression method"
        );
        // Unix file type in external attributes, when present, must be a
        // regular file or directory. Links and special files refuse.
        if central.version_made_by >> 8 == 3 {
            let mode = central.external_attrs >> 16;
            let kind = mode & 0o170000;
            ensure!(
                kind == 0 || kind == 0o100000 || kind == 0o040000,
                "archive links and special files are forbidden"
            );
        }
        let directory = central.name.ends_with('/');
        if directory {
            ensure!(
                central.expanded == 0 && central.compressed == 0,
                "ZIP directory entry carries data"
            );
        }
        report.expanded_bytes = report
            .expanded_bytes
            .checked_add(central.expanded as u64)
            .context("archive size overflow")?;
        ensure!(
            report.expanded_bytes <= limits.max_expanded_bytes as u64,
            "archive expansion limit exceeded"
        );
        // Per-entry ratio bound on top of the total expansion budget.
        ensure!(
            central.expanded <= 1 << 20
                || central.expanded <= central.compressed.saturating_mul(100).max(1 << 20),
            "archive entry compression ratio limit exceeded"
        );

        // Cross-check the local header against the central directory.
        let local = central.local_offset;
        ensure!(
            bytes.get(local..local + 4) == Some(b"PK\x03\x04".as_slice()),
            "invalid ZIP local file header"
        );
        let local_flags = u16_at(bytes, local + 6)?;
        let local_method = u16_at(bytes, local + 8)?;
        let local_crc = u32_at(bytes, local + 14)?;
        let local_compressed = u32_at(bytes, local + 18)?;
        let local_expanded = u32_at(bytes, local + 22)?;
        let local_name_len = usize::from(u16_at(bytes, local + 26)?);
        let local_extra_len = usize::from(u16_at(bytes, local + 28)?);
        let local_name = bytes
            .get(local + 30..local + 30 + local_name_len)
            .context("truncated ZIP local name")?;
        ensure!(
            local_name == central.name.as_bytes()
                && local_flags == central.flags
                && local_method == central.method,
            "ZIP local and central headers disagree"
        );
        let descriptor = central.flags & 0x8 != 0;
        if descriptor {
            ensure!(
                local_crc == 0 && local_compressed == 0 && local_expanded == 0,
                "ZIP data-descriptor entry repeats sizes in its local header"
            );
        } else {
            ensure!(
                local_crc == central.crc
                    && local_compressed as usize == central.compressed
                    && local_expanded as usize == central.expanded,
                "ZIP local and central headers disagree"
            );
        }
        let data_start = local + 30 + local_name_len + local_extra_len;
        let data_end = data_start
            .checked_add(central.compressed)
            .context("ZIP entry size overflow")?;
        ensure!(data_end <= cd_offset, "ZIP entry data overruns the archive");
        let mut record_end = data_end;
        if descriptor {
            // Optional signature, then crc/compressed/expanded (no ZIP64).
            let mut at = data_end;
            if bytes.get(at..at + 4) == Some(b"PK\x07\x08".as_slice()) {
                at += 4;
            }
            ensure!(
                u32_at(bytes, at)? == central.crc
                    && u32_at(bytes, at + 4)? as usize == central.compressed
                    && u32_at(bytes, at + 8)? as usize == central.expanded,
                "ZIP data descriptor disagrees with the central directory"
            );
            record_end = at + 12;
            ensure!(
                record_end <= cd_offset,
                "ZIP entry data overruns the archive"
            );
        }
        occupied.push((local, record_end));

        // Decompress under the declared expanded size, hashing as we go.
        // Only source/metadata entries are retained, each source-bounded.
        let keep = !directory && retain(&central.name);
        if keep && central.expanded > limits.max_source_bytes {
            report
                .gaps
                .push(format!("source_file_limit_exceeded:{}", central.name));
        }
        let retain_bytes = keep && central.expanded <= limits.max_source_bytes;
        let compressed = &bytes[data_start..data_end];
        let mut reader: Box<dyn Read> = match central.method {
            0 => Box::new(compressed),
            _ => Box::new(flate2::read::DeflateDecoder::new(compressed)),
        };
        let mut hasher = Sha256::new();
        let mut prefix: Vec<u8> = Vec::new();
        let mut data = Vec::new();
        let mut buffer = [0u8; 8192];
        let mut produced = 0usize;
        let mut crc_data: Vec<u8> = Vec::new();
        loop {
            let read = reader
                .read(&mut buffer)
                .context("ZIP entry decompression failed")?;
            if read == 0 {
                break;
            }
            produced = produced
                .checked_add(read)
                .context("archive size overflow")?;
            ensure!(
                produced <= central.expanded,
                "ZIP entry expands beyond its declared size"
            );
            hasher.update(&buffer[..read]);
            if prefix.len() < 512 {
                let take = (512 - prefix.len()).min(read);
                prefix.extend_from_slice(&buffer[..take]);
            }
            // CRC needs the bytes; retain them only when not already kept
            // and the entry is small enough to be CRC-checked in memory.
            // Larger entries rely on RECORD SHA-256, which is stronger.
            if retain_bytes {
                data.extend_from_slice(&buffer[..read]);
            } else if produced <= limits.max_source_bytes {
                crc_data.extend_from_slice(&buffer[..read]);
            }
        }
        ensure!(
            produced == central.expanded,
            "ZIP entry size disagrees with the central directory"
        );
        if central.method == 0 {
            ensure!(
                central.compressed == central.expanded,
                "stored ZIP entry size mismatch"
            );
        }
        let crc_bytes: &[u8] = if retain_bytes { &data } else { &crc_data };
        if crc_bytes.len() == produced {
            ensure!(crc32(crc_bytes) == central.crc, "ZIP entry CRC mismatch");
        }
        entries.push(Entry {
            name: central.name,
            directory,
            prefix,
            data,
            sha256: hasher.finalize().into(),
            size: produced as u64,
            retained: retain_bytes,
        });
    }
    // Local records must not overlap each other or the central directory,
    // and the first must start at byte 0 (no prepended executable stub).
    occupied.sort_unstable();
    ensure!(
        occupied.first().is_some_and(|(start, _)| *start == 0),
        "ZIP archive has prepended data"
    );
    for pair in occupied.windows(2) {
        ensure!(pair[0].1 <= pair[1].0, "ZIP entry records overlap");
    }
    if let Some((_, end)) = occupied.last() {
        ensure!(*end <= cd_offset, "ZIP entry records overlap the directory");
    }
    Ok(entries)
}

/// Parse RFC 822-style headers with folding. Duplicate singleton headers and
/// malformed lines are errors, never guesses.
fn headers(text: &str) -> Result<Vec<(String, String)>> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            break; // body (long description) is not metadata
        }
        if line.starts_with([' ', '\t']) {
            let last = out
                .last_mut()
                .context("metadata continuation without a header")?;
            last.1.push(' ');
            last.1.push_str(line.trim());
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .context("malformed metadata header line")?;
        ensure!(
            !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            "malformed metadata header name"
        );
        out.push((name.to_ascii_lowercase(), value.trim().to_owned()));
    }
    Ok(out)
}
fn singleton<'a>(headers: &'a [(String, String)], name: &str) -> Result<Option<&'a str>> {
    let mut values = headers
        .iter()
        .filter(|(n, _)| n == name)
        .map(|(_, v)| v.as_str());
    let first = values.next();
    ensure!(values.next().is_none(), "duplicate {name} metadata header");
    Ok(first)
}
fn all(headers: &[(String, String)], name: &str) -> Vec<String> {
    headers
        .iter()
        .filter(|(n, _)| n == name)
        .map(|(_, v)| v.clone())
        .collect()
}

/// Minimal CSV row parser for RECORD (quoted fields, doubled quotes).
fn csv_row(line: &str) -> Result<Vec<String>> {
    let mut fields = Vec::new();
    let mut field = String::new();
    let mut chars = line.chars().peekable();
    let mut quoted = false;
    loop {
        match chars.next() {
            None => {
                fields.push(field);
                return Ok(fields);
            }
            Some('"') if quoted && chars.peek() == Some(&'"') => {
                field.push('"');
                chars.next();
            }
            Some('"') => quoted = !quoted,
            Some(',') if !quoted => fields.push(std::mem::take(&mut field)),
            Some(c) => field.push(c),
        }
    }
}

fn archive_magic(bytes: &[u8]) -> bool {
    bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"\x1f\x8b")
        || bytes.starts_with(b"BZh")
        || bytes.starts_with(b"\xfd7zXZ\x00")
        || bytes.starts_with(b"7z\xbc\xaf\x27\x1c")
        || bytes.starts_with(b"Rar!")
        || bytes.starts_with(b"\x28\xb5\x2f\xfd")
        || bytes.get(257..262) == Some(b"ustar".as_slice())
}
fn executable_magic(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\x7fELF")
        || bytes.starts_with(b"MZ")
        || bytes.starts_with(b"\0asm")
        || [
            &b"\xfe\xed\xfa\xce"[..],
            &b"\xce\xfa\xed\xfe"[..],
            &b"\xfe\xed\xfa\xcf"[..],
            &b"\xcf\xfa\xed\xfe"[..],
            &b"\xca\xfe\xba\xbe"[..],
            &b"\xbe\xba\xfe\xca"[..],
        ]
        .iter()
        .any(|m| bytes.starts_with(m))
}

pub(super) fn inspect(
    bytes: &[u8],
    filename: &str,
    limits: &Limits,
    report: &mut Report,
) -> Result<()> {
    ensure!(
        report.identity.ecosystem == "PyPI",
        "wheel inspection requires a PyPI identity"
    );
    let parsed = parse_filename(filename)?;
    ensure!(
        normalize_name(&parsed.distribution) == report.identity.name,
        "wheel filename distribution does not match the requested identity"
    );
    ensure!(
        escape_component(&report.identity.version, false) == parsed.version,
        "wheel filename version does not match the requested identity"
    );
    let entries = read_entries(bytes, limits, report)?;
    let files: BTreeMap<&str, &Entry> = entries
        .iter()
        .filter(|e| !e.directory)
        .map(|e| (e.name.as_str(), e))
        .collect();

    // Exactly one root .dist-info directory, named for this distribution.
    let mut dist_infos = BTreeSet::new();
    for name in files.keys() {
        if let Some((first, _)) = name.split_once('/')
            && first.ends_with(".dist-info")
        {
            dist_infos.insert(first.to_owned());
        }
    }
    ensure!(
        dist_infos.len() == 1,
        "wheel must contain exactly one root .dist-info directory"
    );
    let dist_info = dist_infos.into_iter().next().unwrap_or_default();
    let expected_dist_info = format!(
        "{}-{}.dist-info",
        escape_component(&report.identity.name, true),
        escape_component(&report.identity.version, false)
    );
    // Builders escape the original name, whose separators all become `_`;
    // compare after normalization so `my_pkg`/`my-pkg` spellings agree.
    ensure!(
        normalize_name(dist_info.trim_end_matches(".dist-info"))
            == normalize_name(expected_dist_info.trim_end_matches(".dist-info")),
        ".dist-info directory does not match the requested identity"
    );

    let metadata_entry = files
        .get(format!("{dist_info}/METADATA").as_str())
        .context("wheel METADATA is missing")?;
    ensure!(
        metadata_entry.retained,
        "wheel METADATA exceeds source limit"
    );
    let metadata_text =
        std::str::from_utf8(&metadata_entry.data).context("wheel METADATA is not UTF-8")?;
    let metadata = headers(metadata_text)?;
    let metadata_version = singleton(&metadata, "metadata-version")?
        .context("METADATA lacks Metadata-Version")?
        .to_owned();
    ensure!(
        ["1.0", "1.1", "1.2", "2.0", "2.1", "2.2", "2.3", "2.4"]
            .contains(&metadata_version.as_str()),
        "unsupported Metadata-Version"
    );
    let metadata_name = singleton(&metadata, "name")?
        .context("METADATA lacks Name")?
        .to_owned();
    let metadata_version_value = singleton(&metadata, "version")?
        .context("METADATA lacks Version")?
        .to_owned();
    ensure!(
        normalize_name(&metadata_name) == report.identity.name,
        "METADATA Name does not match the requested identity"
    );
    // PEP 440 equivalence, not string equality: `1.0.0` metadata for a
    // `1.0` identity is the same version. Filename and .dist-info
    // components above stay exact-escaped identity spellings.
    ensure!(
        zoli_intel::pep440::equivalent(&metadata_version_value, &report.identity.version)
            .unwrap_or(false),
        "METADATA Version is not PEP 440-equivalent to the requested identity"
    );

    let wheel_entry = files
        .get(format!("{dist_info}/WHEEL").as_str())
        .context("wheel WHEEL file is missing")?;
    ensure!(
        wheel_entry.retained,
        "wheel WHEEL file exceeds source limit"
    );
    let wheel_text =
        std::str::from_utf8(&wheel_entry.data).context("wheel WHEEL file is not UTF-8")?;
    let wheel_headers = headers(wheel_text)?;
    ensure!(
        singleton(&wheel_headers, "wheel-version")? == Some("1.0"),
        "unsupported Wheel-Version"
    );
    let root_is_purelib = match singleton(&wheel_headers, "root-is-purelib")? {
        Some("true") => true,
        Some("false") => false,
        _ => bail!("WHEEL Root-Is-Purelib must be true or false"),
    };
    if let Some(build) = singleton(&wheel_headers, "build")? {
        ensure!(
            parsed.build.as_deref() == Some(build),
            "WHEEL Build does not match the filename build tag"
        );
    }
    let mut declared_tags = BTreeSet::new();
    for tag in all(&wheel_headers, "tag") {
        let parts: Vec<&str> = tag.split('-').collect();
        ensure!(parts.len() == 3, "malformed WHEEL Tag");
        declared_tags.insert((
            parts[0].to_owned(),
            parts[1].to_owned(),
            parts[2].to_owned(),
        ));
    }
    let mut filename_tags = BTreeSet::new();
    for python in &parsed.python_tags {
        for abi in &parsed.abi_tags {
            for platform in &parsed.platform_tags {
                filename_tags.insert((python.clone(), abi.clone(), platform.clone()));
            }
        }
    }
    ensure!(
        declared_tags == filename_tags,
        "WHEEL Tag set does not match the filename tags"
    );
    ensure!(
        root_is_purelib == parsed.platform_tags.iter().all(|t| t == "any"),
        "WHEEL Root-Is-Purelib disagrees with the platform tags"
    );

    // RECORD: every file listed once with a matching SHA-256 and size;
    // RECORD itself may carry an empty hash/size. Nothing extra, nothing
    // missing, no other hash algorithms.
    let record_path = format!("{dist_info}/RECORD");
    let record_entry = files
        .get(record_path.as_str())
        .context("wheel RECORD is missing")?;
    ensure!(record_entry.retained, "wheel RECORD exceeds source limit");
    let record_text =
        std::str::from_utf8(&record_entry.data).context("wheel RECORD is not UTF-8")?;
    let mut recorded: BTreeMap<String, (String, String)> = BTreeMap::new();
    for line in record_text.lines() {
        if line.is_empty() {
            continue;
        }
        let fields = csv_row(line)?;
        ensure!(fields.len() == 3, "malformed RECORD row");
        ensure!(
            recorded
                .insert(fields[0].clone(), (fields[1].clone(), fields[2].clone()))
                .is_none(),
            "duplicate RECORD row"
        );
    }
    let mut record_verified = true;
    for (name, entry) in &files {
        let Some((hash, size)) = recorded.get(*name) else {
            record_verified = false;
            report.gaps.push(format!("record_missing_entry:{name}"));
            continue;
        };
        if *name == record_path && hash.is_empty() && size.is_empty() {
            continue;
        }
        let expected = format!("sha256={}", URL_SAFE_NO_PAD.encode(entry.sha256));
        if *hash != expected || size.parse::<u64>().ok() != Some(entry.size) {
            record_verified = false;
            report.gaps.push(format!("record_mismatch:{name}"));
        }
    }
    for name in recorded.keys() {
        if !files.contains_key(name.as_str()) {
            record_verified = false;
            report.gaps.push(format!("record_extra_entry:{name}"));
        }
    }

    // Entry points are recorded, and their target modules must exist.
    let mut entry_points = Vec::new();
    if let Some(entry) = files.get(format!("{dist_info}/entry_points.txt").as_str()) {
        ensure!(entry.retained, "entry_points.txt exceeds source limit");
        let text = std::str::from_utf8(&entry.data).context("entry_points.txt is not UTF-8")?;
        let mut group = String::new();
        for (index, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                group = line[1..line.len() - 1].trim().to_owned();
                ensure!(!group.is_empty(), "empty entry point group");
                continue;
            }
            let (name, target) = line.split_once('=').context("malformed entry point line")?;
            let name = name.trim();
            let target = target.trim();
            ensure!(
                !group.is_empty() && !name.is_empty() && !target.is_empty(),
                "malformed entry point line"
            );
            entry_points.push(format!("{group}:{name}={target}"));
            let module = target
                .split(':')
                .next()
                .unwrap_or_default()
                .split('[')
                .next()
                .unwrap_or_default()
                .trim();
            let module_path = module.replace('.', "/");
            let exists = files.contains_key(format!("{module_path}.py").as_str())
                || files.contains_key(format!("{module_path}/__init__.py").as_str())
                || files.keys().any(|n| {
                    n.starts_with(&format!("{module_path}."))
                        && (n.ends_with(".so") || n.ends_with(".pyd"))
                });
            if !exists {
                report.gaps.push(format!(
                    "missing_entry_point_target:{}:{}",
                    group,
                    index + 1
                ));
            }
        }
    }

    // Content coverage: Python sources scanned; opaque executable content
    // (native extensions, bytecode, nested archives, other script
    // languages, executables) refuses completion, as in npm inspection.
    let mut python_files = 0usize;
    let mut pth_files = 0usize;
    for (name, entry) in &files {
        let lower = name.to_ascii_lowercase();
        let in_dist_info = name.starts_with(&format!("{dist_info}/"));
        let in_data_scripts = lower.contains(".data/scripts/");
        if lower.ends_with(".py")
            || lower.ends_with(".pyw")
            || (in_data_scripts && entry.retained && is_python_script(&entry.data))
        {
            python_files += 1;
            report.source_files += 1;
            if !entry.retained {
                continue; // gap already recorded
            }
            match std::str::from_utf8(&entry.data) {
                Ok(text) => {
                    if lower.ends_with("/setup.py") || lower == "setup.py" {
                        report.findings.push(Finding {
                            rule_id: "ZOLI-PY-101".into(),
                            rule_version: "1.0.0".into(),
                            severity: "informational".into(),
                            confidence: "high".into(),
                            file: (*name).to_owned(),
                            line: 1,
                            explanation:
                                "setup.py present in wheel; wheel installers do not execute it, and it was only scanned statically"
                                    .into(),
                            observations: vec![],
                        });
                    }
                    // sitecustomize/usercustomize at the install root run
                    // at every interpreter startup, like an executable
                    // .pth line.
                    let base = lower.rsplit('/').next().unwrap_or(&lower);
                    let at_root = !name.contains('/')
                        || lower.contains(".data/purelib/")
                            && lower
                                .rsplit(".data/purelib/")
                                .next()
                                .is_some_and(|r| !r.contains('/'))
                        || lower.contains(".data/platlib/")
                            && lower
                                .rsplit(".data/platlib/")
                                .next()
                                .is_some_and(|r| !r.contains('/'));
                    if at_root && matches!(base, "sitecustomize.py" | "usercustomize.py") {
                        report.findings.push(Finding {
                            rule_id: "ZOLI-PY-104".into(),
                            rule_version: "1.0.0".into(),
                            severity: "medium".into(),
                            confidence: "high".into(),
                            file: (*name).to_owned(),
                            line: 1,
                            explanation: "sitecustomize/usercustomize module runs at Python interpreter startup; review it as an install-time hook".into(),
                            observations: vec![],
                        });
                    }
                    python::scan(name, text, report);
                }
                Err(_) => report.gaps.push(format!("source_is_not_utf8:{name}")),
            }
            continue;
        }
        if lower.ends_with(".pth") {
            pth_files += 1;
            if entry.retained {
                match std::str::from_utf8(&entry.data) {
                    Ok(text) => inspect_pth(name, text, report),
                    Err(_) => report.gaps.push(format!("source_is_not_utf8:{name}")),
                }
            }
            continue;
        }
        let extension = lower.rsplit('.').next().unwrap_or_default();
        let opaque = matches!(
            extension,
            "so" | "pyd"
                | "dll"
                | "dylib"
                | "exe"
                | "pyc"
                | "pyo"
                | "wasm"
                | "node"
                | "sh"
                | "bash"
                | "zsh"
                | "fish"
                | "rb"
                | "pl"
                | "ps1"
                | "bat"
                | "cmd"
                | "zip"
                | "whl"
                | "tar"
                | "tgz"
                | "gz"
                | "bz2"
                | "xz"
                | "7z"
                | "rar"
                | "a"
                | "o"
                | "obj"
                | "lib"
                | "bin"
                | "gpg"
                | "pgp"
                | "age"
                | "enc"
        ) || lower.contains(".so.")
            || executable_magic(&entry.prefix)
            || archive_magic(&entry.prefix)
            || entry.prefix.starts_with(b"#!");
        if in_dist_info && !opaque {
            report.data_files += 1;
        } else if opaque || in_data_scripts {
            // .data/scripts entries that are not Python scripts install as
            // executables; without a declared interpreter we can scan,
            // they are opaque.
            report
                .gaps
                .push(format!("unsupported_executable_content:{name}"));
        } else {
            report.data_files += 1;
        }
    }
    if python_files == 0 {
        report.gaps.push("no_python_source_files_in_wheel".into());
    }

    report.wheel = Some(WheelDetails {
        filename: filename.to_owned(),
        distribution: parsed.distribution,
        version: parsed.version,
        build: parsed.build,
        python_tags: parsed.python_tags,
        abi_tags: parsed.abi_tags,
        platform_tags: parsed.platform_tags,
        dist_info,
        metadata_version,
        metadata_name,
        metadata_version_value,
        requires_dist: all(&metadata, "requires-dist"),
        provides_extra: all(&metadata, "provides-extra"),
        requires_python: singleton(&metadata, "requires-python")?.map(str::to_owned),
        root_is_purelib,
        entry_points,
        record_verified,
        python_files,
        pth_files,
    });
    Ok(())
}

fn is_python_script(data: &[u8]) -> bool {
    if !data.starts_with(b"#!") {
        return false;
    }
    let header = data.split(|b| *b == b'\n').next().unwrap_or_default();
    let Ok(header) = std::str::from_utf8(&header[2..]) else {
        return false;
    };
    let tokens: Vec<&str> = header.split_whitespace().collect();
    let Some(first) = tokens.first() else {
        return false;
    };
    let interpreter = first.rsplit('/').next().unwrap_or(first);
    let is_python = |value: &str| {
        value == "python"
            || value.strip_prefix("python").is_some_and(|rest| {
                !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit() || c == '.')
            })
    };
    is_python(interpreter)
        || interpreter == "env"
            && tokens
                .iter()
                .skip(1)
                .find(|t| !t.starts_with('-'))
                .is_some_and(|t| is_python(t.rsplit('/').next().unwrap_or(t)))
}

/// `.pth` files run at interpreter startup: `import ...` lines execute,
/// plain lines only extend `sys.path`.
fn inspect_pth(name: &str, text: &str, report: &mut Report) {
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with("import ") || line.starts_with("import\t") || line == "import" {
            report.findings.push(Finding {
                rule_id: "ZOLI-PY-103".into(),
                rule_version: "1.0.0".into(),
                severity: "medium".into(),
                confidence: "high".into(),
                file: name.to_owned(),
                line: index + 1,
                explanation:
                    "Executable .pth line runs at Python interpreter startup; review it as an install-time hook"
                        .into(),
                observations: vec![],
            });
            // The import line is Python code; scan it with the same rules.
            python::scan_at(name, line, index, report);
        }
    }
}
