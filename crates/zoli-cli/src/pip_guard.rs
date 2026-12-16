//! Guarded pip installation (Phase 3 milestone 4).
//!
//! Supported surface, deliberately narrow:
//! `zoli wrap pip -- install -r requirements.txt [--target DIR]
//! [--index-url APPROVED] [--root-extra name:extra] [--pre] [-q|-v]`
//! where the requirements file is the complete strict hash-pinned set
//! (`name==version --hash=sha256:…` for every distribution, including
//! transitive dependencies). Nothing is resolved by pip: each exact
//! wheel is acquired from the one approved index, bound to its pin,
//! inspected, checked against the signed feed and publish-age policy,
//! and proven a complete selection for the target environment derived
//! from pip's own interpreter. Only then are the approved bytes placed
//! in an invocation-private wheelhouse and pip started offline against
//! it (`--no-index --find-links <wheelhouse> --require-hashes
//! --no-deps --only-binary=:all: --no-cache-dir --force-reinstall`)
//! with a sanitised environment and empty pip config, after a final
//! input/config/feed/index/wheelhouse recheck. pip stdout, stderr and
//! exit status are preserved; Zoli diagnostics go to stderr and every
//! report is audited before pip runs.
//!
//! Everything else refuses as a usage error before pip starts: other
//! pip commands, positional specs, unpinned/ranged requirements (the
//! strict reader's gaps), sdists, URL/editable/VCS/local sources,
//! constraint files, index overrides that are not already approved in
//! Zoli configuration, platform/python overrides (the target is the
//! interpreter pip will install into, never a claim), build-isolation
//! controls and destination overrides other than `--target`.
use super::{Cli, FeedProvenance, Usage, config, guard, mode, output, quality, suspicious};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Instant,
};
use zoli_intel::{
    feed::{Store, read_bounded, sha256},
    model::{GoTime, Identity, QueryResponse},
};
use zoli_pms::{
    requirements::Requirements,
    selection::{
        RootRequest, SelectedDistribution, SelectionOptions, SelectionReport, TargetEnvironment,
        evaluate, normalize_name, tag_compatible,
    },
};
use zoli_policy::{
    Action, Mode,
    assessment::{Decision, Evidence, Suspicious, decide},
};
use zoli_proxy::python::{IndexFile, PythonIndexClient, canonical_index_url};

/// pip majors this guard's invocation contract is validated against.
/// Older pip lacks the exact offline/hash semantics relied on here;
/// newer majors refuse until revalidated, mirroring the npm 10 rule.
const SUPPORTED_PIP_MAJORS: &[u64] = &[23, 24, 25, 26];

pub(crate) fn usage(message: impl Into<String>) -> anyhow::Error {
    Usage(message.into()).into()
}

#[derive(Debug, Default)]
struct InstallArgs {
    requirements: PathBuf,
    target: Option<PathBuf>,
    index_url: Option<String>,
    root_extras: Vec<(String, String)>,
    allow_prereleases: bool,
    verbosity: Vec<String>,
}

fn parse_args(args: &[String]) -> Result<InstallArgs> {
    if args.first().map(String::as_str) != Some("install") {
        return Err(usage(
            "guarded pip supports `install -r requirements.txt` only; other pip commands are refused",
        ));
    }
    let mut parsed = InstallArgs::default();
    let mut requirements: Option<PathBuf> = None;
    let mut rest = args[1..].iter();
    while let Some(arg) = rest.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((flag, value)) if flag.starts_with("--") => (flag, Some(value.to_owned())),
            _ => (arg.as_str(), None),
        };
        let value = |rest: &mut std::slice::Iter<'_, String>| -> Result<String> {
            match &inline {
                Some(value) if !value.is_empty() => Ok(value.clone()),
                _ => rest
                    .next()
                    .cloned()
                    .ok_or_else(|| usage(format!("{flag} requires a value"))),
            }
        };
        match flag {
            "-r" | "--requirement" => {
                if requirements.is_some() {
                    return Err(usage("guarded pip accepts exactly one requirements file"));
                }
                requirements = Some(PathBuf::from(value(&mut rest)?));
            }
            "--target" => {
                if parsed.target.is_some() {
                    return Err(usage("--target given twice"));
                }
                parsed.target = Some(PathBuf::from(value(&mut rest)?));
            }
            "--index-url" => {
                if parsed.index_url.is_some() {
                    return Err(usage("--index-url given twice"));
                }
                parsed.index_url = Some(value(&mut rest)?);
            }
            "--root-extra" => {
                let text = value(&mut rest)?;
                let (name, extra) = text
                    .split_once(':')
                    .filter(|(name, extra)| !name.is_empty() && !extra.is_empty())
                    .ok_or_else(|| usage("--root-extra expects name:extra"))?;
                parsed
                    .root_extras
                    .push((normalize_name(name), extra.to_owned()));
            }
            // Redundant with the invocation Zoli constructs; accepted so
            // an already-hardened command line keeps working unchanged.
            "--require-hashes"
            | "--no-deps"
            | "--no-cache-dir"
            | "--no-index"
            | "--force-reinstall"
            | "--disable-pip-version-check"
            | "--no-input" => {
                if inline.is_some() {
                    return Err(usage(format!("{flag} takes no value")));
                }
            }
            "--only-binary" => {
                if value(&mut rest)? != ":all:" {
                    return Err(usage(
                        "guarded pip installs wheels only; --only-binary must be :all:",
                    ));
                }
            }
            "--pre" => parsed.allow_prereleases = true,
            "-q" | "--quiet" | "-v" | "--verbose" => parsed.verbosity.push(flag.to_owned()),
            _ => {
                return Err(usage(format!(
                    "guarded pip refuses {arg:?}: only `install -r requirements.txt` with \
                     --target, an already-approved --index-url, --root-extra, --pre and \
                     -q/-v is supported; specs, sdists, URL/editable/VCS sources, \
                     constraint files, index/platform/python/build overrides refuse"
                )));
            }
        }
    }
    parsed.requirements = requirements
        .ok_or_else(|| usage("guarded pip requires -r requirements.txt (hash-pinned)"))?;
    Ok(parsed)
}

/// Input bytes bound to the approval: pinned inputs and Zoli config.
/// Rechecked immediately before the installer starts, like the npm guard.
pub(crate) struct Inputs(BTreeMap<PathBuf, Option<Vec<u8>>>);
impl Inputs {
    pub(crate) fn capture(paths: &[PathBuf]) -> Result<Self> {
        let mut files = BTreeMap::new();
        for path in paths {
            let bytes = match std::fs::symlink_metadata(path) {
                Ok(metadata) => {
                    ensure!(
                        metadata.is_file() && !metadata.file_type().is_symlink(),
                        "guard input must be a regular file: {}",
                        path.display()
                    );
                    Some(read_bounded(path, 20 << 20)?)
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(e.into()),
            };
            files.insert(path.clone(), bytes);
        }
        Ok(Self(files))
    }
    pub(crate) fn verify(&self) -> Result<()> {
        let paths: Vec<PathBuf> = self.0.keys().cloned().collect();
        ensure!(
            self.0 == Self::capture(&paths)?.0,
            "pinned inputs or Zoli configuration changed during assessment; run again"
        );
        Ok(())
    }
    pub(crate) fn digest(&self) -> Result<String> {
        Ok(sha256(&serde_json::to_vec(&self.0)?))
    }
    pub(crate) fn bytes(&self, path: &Path) -> Result<Vec<u8>> {
        self.0
            .get(path)
            .cloned()
            .flatten()
            .with_context(|| format!("guard input is missing: {}", path.display()))
    }
    pub(crate) fn digests(&self) -> BTreeMap<String, Option<String>> {
        self.0
            .iter()
            .map(|(path, bytes)| {
                (
                    path.display().to_string(),
                    bytes.as_ref().map(|bytes| sha256(bytes)),
                )
            })
            .collect()
    }
}

/// Environment for every pip/python child: no inherited pip or Python
/// configuration can redirect resolution, inject startup code or select
/// a cache. `PIP_CONFIG_FILE` points at a private empty file so user,
/// site and virtualenv pip.conf files are all ignored.
fn sanitised(command: &mut Command, pip_config: &Path) {
    for (key, _) in std::env::vars_os() {
        let lower = key.to_string_lossy().to_ascii_lowercase();
        if lower.starts_with("pip_")
            || [
                "pythonpath",
                "pythonstartup",
                "pythonhome",
                "pythonuserbase",
                "virtual_env",
                "conda_prefix",
                "conda_default_env",
            ]
            .contains(&lower.as_str())
        {
            command.env_remove(key);
        }
    }
    command
        .env("PIP_CONFIG_FILE", pip_config)
        .env("PIP_NO_CACHE_DIR", "1")
        .env("PIP_DISABLE_PIP_VERSION_CHECK", "1")
        .env("PIP_NO_INPUT", "1")
        .env("PYTHONNOUSERSITE", "1")
        .env("ZOLI_WRAPPED", "1");
}

/// Remove inherited tool/Python configuration from a child command:
/// every variable with one of `prefixes` (case-insensitive) or named
/// in `keys`, so config files and caches cannot redirect the tool.
pub(crate) fn sanitise(command: &mut Command, prefixes: &[&str], keys: &[&str]) {
    for (key, _) in std::env::vars_os() {
        let lower = key.to_string_lossy().to_ascii_lowercase();
        if prefixes.iter().any(|prefix| lower.starts_with(prefix)) || keys.contains(&lower.as_str())
        {
            command.env_remove(key);
        }
    }
    command
        .env("PYTHONNOUSERSITE", "1")
        .env("ZOLI_WRAPPED", "1");
}

/// PATH for adapter children: absolute entries only, with Zoli's own
/// shim directory removed so a tool never recurses into a shim.
pub(crate) fn child_path(home: &Path) -> std::ffi::OsString {
    let skip = zoli_shell::ci_directory(home);
    let skip = skip.canonicalize().unwrap_or(skip);
    let entries: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|path| {
            std::env::split_paths(&path)
                .filter(|dir| {
                    dir.is_absolute()
                        && *dir != skip
                        && dir.canonicalize().is_ok_and(|resolved| resolved != skip)
                })
                .collect()
        })
        .unwrap_or_default();
    std::env::join_paths(entries).unwrap_or_default()
}

/// Nested invocation through a shim (`ZOLI_WRAPPED=1`): run the real
/// program directly, mirroring the npm/pip guard contract.
pub(crate) fn nested(program: &str, args: &[String]) -> Option<Result<u8>> {
    if !std::env::var("ZOLI_WRAPPED").is_ok_and(|value| value == "1") {
        return None;
    }
    Some((|| {
        let home = config::Config::home()?;
        let executable = guard::executable(program, &home)?;
        let status = Command::new(executable)
            .args(args)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()?;
        Ok(guard::code(status))
    })())
}

struct Interpreter {
    pip: PathBuf,
    pip_version: String,
    target: TargetEnvironment,
}

const PROBE: &str = r#"
import json, os, platform, sys, sysconfig
info = sys.version_info
impl = sys.implementation
print(json.dumps({
  "version": [info.major, info.minor, info.micro, info.releaselevel, info.serial],
  "implementation_name": impl.name,
  "implementation_version": list(impl.version[:3]),
  "platform_python_implementation": platform.python_implementation(),
  "os_name": os.name,
  "sys_platform": sys.platform,
  "platform_machine": platform.machine(),
  "platform_system": platform.system(),
  "platform_release": platform.release(),
  "platform_version": platform.version(),
  "libc": list(platform.libc_ver()),
  "mac_ver": platform.mac_ver()[0],
  "soabi": sysconfig.get_config_var("SOABI") or "",
}))
"#;

pub(crate) fn python_for(pip: &Path, home: &Path) -> Result<PathBuf> {
    // A venv/system pip script names its interpreter in the shebang;
    // that interpreter, not an ambient python3, is the install target.
    if let Ok(bytes) = read_bounded(pip, 1 << 20)
        && let Some(first) = bytes.split(|b| *b == b'\n').next()
        && let Ok(line) = std::str::from_utf8(first)
        && let Some(interpreter) = line.strip_prefix("#!")
    {
        let interpreter = interpreter.trim();
        let path = Path::new(interpreter);
        if path.is_absolute() && path.is_file() {
            return Ok(path.to_owned());
        }
        if let Some(rest) = interpreter.strip_prefix("/usr/bin/env ") {
            let name = rest.split_whitespace().next().unwrap_or_default();
            if !name.is_empty() && !name.contains('/') {
                return guard::executable(name, home);
            }
        }
    }
    if let Some(directory) = pip.parent() {
        for name in ["python3", "python"] {
            let candidate = directory.join(name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    guard::executable("python3", home)
}

fn probe(pip: &Path, pip_config: &Path, home: &Path) -> Result<Interpreter> {
    let mut version_command = Command::new(pip);
    sanitised(&mut version_command, pip_config);
    let version = version_command.arg("--version").output()?;
    ensure!(version.status.success(), "pip --version failed");
    let version_text = String::from_utf8(version.stdout).context("pip --version is not UTF-8")?;
    // `pip 24.0 from /path/to/pip (python 3.12)`
    let mut fields = version_text.split_whitespace();
    ensure!(
        fields.next() == Some("pip"),
        "unexpected pip --version output"
    );
    let pip_version = fields
        .next()
        .context("pip --version has no version")?
        .to_owned();
    let major: u64 = pip_version
        .split('.')
        .next()
        .and_then(|part| part.parse().ok())
        .context("pip version is not numeric")?;
    ensure!(
        SUPPORTED_PIP_MAJORS.contains(&major),
        "this install guard is validated for pip 23-26; pip {pip_version} refuses execution"
    );
    let pip_python = version_text
        .rsplit("(python ")
        .next()
        .and_then(|rest| rest.strip_suffix(")\n").or_else(|| rest.strip_suffix(')')))
        .map(str::trim)
        .context("pip --version does not name its Python")?
        .to_owned();

    let python = python_for(pip, home)?;
    let target = probe_python(&python)?;
    ensure!(
        pip_python == target.python_version,
        "pip runs under Python {pip_python} but the probed interpreter is {}; refusing to guess the target",
        target.python_version
    );
    Ok(Interpreter {
        pip: pip.to_owned(),
        pip_version,
        target,
    })
}

/// Probe an interpreter for the selection target environment.
/// The interpreter is a fact supplied by the adapter (pip's own,
/// `--python`, a venv); user-claimed platform flags never substitute.
pub(crate) fn probe_python(python: &Path) -> Result<TargetEnvironment> {
    let mut probe_command = Command::new(python);
    sanitise(
        &mut probe_command,
        &["pip_"],
        &[
            "pythonpath",
            "pythonstartup",
            "pythonhome",
            "pythonuserbase",
            "virtual_env",
            "conda_prefix",
            "conda_default_env",
        ],
    );
    let output = probe_command
        .args(["-I", "-c", PROBE])
        .stdin(Stdio::null())
        .output()?;
    ensure!(
        output.status.success(),
        "cannot probe target interpreter {}: {}",
        python.display(),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    let facts: serde_json::Value =
        serde_json::from_slice(&output.stdout).context("interpreter probe did not return JSON")?;
    let text = |key: &str| facts[key].as_str().unwrap_or_default().to_owned();
    let version = facts["version"]
        .as_array()
        .context("probe version missing")?;
    let number = |index: usize| version.get(index).and_then(serde_json::Value::as_u64);
    let (major, minor, micro) = (
        number(0).context("probe major missing")?,
        number(1).context("probe minor missing")?,
        number(2).unwrap_or(0),
    );
    let mut full = format!("{major}.{minor}.{micro}");
    match version.get(3).and_then(serde_json::Value::as_str) {
        Some("alpha") => full.push_str(&format!("a{}", number(4).unwrap_or(0))),
        Some("beta") => full.push_str(&format!("b{}", number(4).unwrap_or(0))),
        Some("candidate") => full.push_str(&format!("rc{}", number(4).unwrap_or(0))),
        _ => {}
    }
    let implementation_name = text("implementation_name");
    let implementation_tag = match implementation_name.as_str() {
        "cpython" => "cp",
        "pypy" => "pp",
        "ironpython" => "ip",
        "jython" => "jy",
        other => {
            return Err(usage(format!(
                "unsupported Python implementation {other:?} for guarded Python installation"
            )));
        }
    }
    .to_owned();
    let implementation_version = if implementation_name == "cpython" {
        full.clone()
    } else {
        facts["implementation_version"]
            .as_array()
            .map(|parts| {
                parts
                    .iter()
                    .filter_map(serde_json::Value::as_u64)
                    .map(|part| part.to_string())
                    .collect::<Vec<_>>()
                    .join(".")
            })
            .filter(|joined| !joined.is_empty())
            .unwrap_or_else(|| full.clone())
    };
    let machine = text("platform_machine");
    ensure!(
        !machine.is_empty(),
        "interpreter reports no platform machine"
    );
    let sys_platform = text("sys_platform");
    let mut platform_tags = Vec::new();
    match sys_platform.as_str() {
        "linux" => {
            platform_tags.push(format!("linux_{machine}"));
            let libc = facts["libc"].as_array().cloned().unwrap_or_default();
            let libc_name = libc
                .first()
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            let libc_version = libc
                .get(1)
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            let mut parts = libc_version.split('.');
            if let (Some(libc_major), Some(libc_minor)) = (
                parts.next().and_then(|p| p.parse::<u64>().ok()),
                parts.next().and_then(|p| p.parse::<u64>().ok()),
            ) {
                match libc_name {
                    "glibc" => {
                        platform_tags.push(format!("manylinux_{libc_major}_{libc_minor}_{machine}"))
                    }
                    "musl" => {
                        platform_tags.push(format!("musllinux_{libc_major}_{libc_minor}_{machine}"))
                    }
                    _ => {}
                }
            }
        }
        "darwin" => {
            let mac = text("mac_ver");
            let mut parts = mac.split('.');
            let (Some(mac_major), Some(mac_minor)) = (
                parts.next().and_then(|p| p.parse::<u64>().ok()),
                parts.next().and_then(|p| p.parse::<u64>().ok()),
            ) else {
                return Err(usage("cannot determine macOS version for the pip target"));
            };
            platform_tags.push(format!("macosx_{mac_major}_{mac_minor}_{machine}"));
        }
        "win32" => {
            platform_tags.push(
                match machine.to_ascii_lowercase().as_str() {
                    "amd64" | "x86_64" => "win_amd64",
                    "arm64" => "win_arm64",
                    _ => "win32",
                }
                .to_owned(),
            );
        }
        other => {
            return Err(usage(format!(
                "unsupported sys_platform {other:?} for guarded Python installation"
            )));
        }
    }
    // Exact ABI from SOABI (`cpython-312-x86_64-linux-gnu`,
    // `cpython-313t-…`); fall back to the CPython exact tag.
    let soabi = text("soabi");
    let abi_tags = match soabi
        .strip_prefix("cpython-")
        .and_then(|rest| rest.split('-').next())
        .filter(|digits| {
            !digits.is_empty()
                && digits
                    .trim_end_matches('t')
                    .bytes()
                    .all(|b| b.is_ascii_digit())
        }) {
        Some(digits) => vec![format!("cp{digits}")],
        None if implementation_tag == "cp" => vec![format!("cp{major}{minor}")],
        None => vec![],
    };
    Ok(TargetEnvironment {
        python_version: format!("{major}.{minor}"),
        python_full_version: full,
        implementation_name,
        implementation_version,
        implementation_tag,
        os_name: text("os_name"),
        sys_platform,
        platform_machine: machine,
        platform_system: text("platform_system"),
        platform_release: text("platform_release"),
        platform_version: text("platform_version"),
        platform_python_implementation: text("platform_python_implementation"),
        abi_tags,
        platform_tags,
    })
}

#[derive(Serialize)]
struct PipNode {
    name: String,
    version: String,
    filename: Option<String>,
    sha256: Option<String>,
    pinned_sha256: Vec<String>,
    feed_verdict: Option<QueryResponse>,
    local_analysis: Option<zoli_inspect::Report>,
    decision: Decision,
    error: Option<String>,
    published_at: Option<GoTime>,
    age_evidence: Option<String>,
}

#[derive(Serialize)]
struct PipAssessment {
    schema: u32,
    scope: String,
    time: GoTime,
    mode: Mode,
    suspicious_policy: Suspicious,
    sequence: i64,
    record_count: i64,
    freshness: String,
    feed_provenance: FeedProvenance,
    index: String,
    target: TargetEnvironment,
    requirements_sha256: String,
    inputs: BTreeMap<String, Option<String>>,
    packages: Vec<PipNode>,
    selection: Option<SelectionReport>,
    decision: Decision,
    elapsed_ms: u128,
    limitations: Vec<&'static str>,
}

fn aggregate_pip(base: Decision, nodes: &[PipNode], selection_complete: bool) -> Decision {
    let mut reasons: BTreeSet<String> = base.reasons.iter().cloned().collect();
    let mut complete = base.complete && selection_complete;
    let mut code = base.exit_code;
    let mut warn = base.action == Action::Warn;
    if !selection_complete {
        reasons.insert("python_selection_incomplete".into());
        if code == 0 {
            code = 12;
        }
    }
    let rank = |code| match code {
        1 => 4,
        10 => 3,
        12 => 2,
        _ => 0,
    };
    for node in nodes {
        complete &= node.decision.complete;
        warn |= node.decision.action == Action::Warn;
        for reason in &node.decision.reasons {
            reasons.insert(reason.clone());
        }
        if rank(node.decision.exit_code) > rank(code) {
            code = node.decision.exit_code;
        }
    }
    if code != 0 || warn {
        reasons.remove("no_actionable_findings_within_declared_scope");
    }
    Decision {
        action: if code != 0 {
            Action::Block
        } else if warn {
            Action::Warn
        } else {
            Action::Allow
        },
        complete,
        exit_code: code,
        reasons: reasons.into_iter().collect(),
    }
}

/// Wheel filename components: distribution, version, optional build,
/// python/abi/platform tag sets (compressed sets expanded).
type WheelTags = (String, String, Vec<String>, Vec<String>, Vec<String>);
fn wheel_tags(filename: &str) -> Option<WheelTags> {
    let stem = filename.strip_suffix(".whl")?;
    let parts: Vec<&str> = stem.split('-').collect();
    let (distribution, version, tags) = match parts.as_slice() {
        [distribution, version, python, abi, platform] => {
            (*distribution, *version, [*python, *abi, *platform])
        }
        [distribution, version, _build, python, abi, platform] => {
            (*distribution, *version, [*python, *abi, *platform])
        }
        _ => return None,
    };
    let expand = |set: &str| set.split('.').map(str::to_owned).collect::<Vec<_>>();
    Some((
        distribution.to_owned(),
        version.to_owned(),
        expand(tags[0]),
        expand(tags[1]),
        expand(tags[2]),
    ))
}

fn tags_compatible(target: &TargetEnvironment, filename: &str) -> bool {
    let Some((_, _, python, abi, platform)) = wheel_tags(filename) else {
        return false;
    };
    python.iter().any(|python| {
        abi.iter().any(|abi| {
            platform
                .iter()
                .any(|platform| tag_compatible(target, python, abi, platform))
        })
    })
}

/// Choose the one listed file that may satisfy a pin, or explain why
/// none may. The pin digest is the approval: a replaced or relisted
/// artifact (same name/version, different digest), a yanked file and
/// an sdist all refuse; several compatible digests refuse as ambiguous
/// rather than letting pip's tag priority choose unassessed bytes.
fn choose_file<'a>(
    files: &'a [IndexFile],
    name: &str,
    version: &str,
    pinned: &[String],
    exact_files: Option<&[(String, String)]>,
    target: &TargetEnvironment,
) -> Result<&'a IndexFile, String> {
    // Poetry lock pins bind filename to digest for every platform
    // file; among target-compatible locked files the most specific
    // tag set wins, as Poetry's own installer would choose. A tie
    // between different digests refuses.
    if let Some(exact) = exact_files {
        let mut candidates: Vec<(&IndexFile, u32)> = Vec::new();
        let mut yanked_match = false;
        for file in files {
            let Some(digest) = &file.sha256 else { continue };
            if !exact
                .iter()
                .any(|(filename, locked)| filename == &file.filename && locked == digest)
            {
                continue;
            }
            if file.yanked {
                yanked_match = true;
                continue;
            }
            if tags_compatible(target, &file.filename) {
                candidates.push((file, tag_specificity(&file.filename)));
            }
        }
        candidates.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.filename.cmp(&b.0.filename)));
        return match candidates.first() {
            Some((file, score)) => {
                let tied = candidates
                    .iter()
                    .filter(|(other, other_score)| {
                        other_score == score && other.sha256 != file.sha256
                    })
                    .count();
                if tied > 0 {
                    Err("several equally specific locked wheels are target-compatible; refusing to choose".into())
                } else {
                    Ok(file)
                }
            }
            None if yanked_match => {
                Err("locked wheel is yanked on the approved index".into())
            }
            None => Err(
                "approved index lists no non-yanked locked wheel compatible with the target                  (replaced or relisted artifacts refuse)"
                    .into(),
            ),
        };
    }
    let mut candidates: Vec<&IndexFile> = Vec::new();
    let mut yanked_match = false;
    let mut sdist_match = false;
    let mut listed = false;
    for file in files {
        let digest_matches = file
            .sha256
            .as_ref()
            .is_some_and(|digest| pinned.iter().any(|pin| pin.eq_ignore_ascii_case(digest)));
        if !file.filename.ends_with(".whl") {
            if digest_matches {
                sdist_match = true;
            }
            continue;
        }
        let Some((distribution, file_version, ..)) = wheel_tags(&file.filename) else {
            continue;
        };
        if normalize_name(&distribution) != name
            || !zoli_intel::pep440::equivalent(&file_version, version).unwrap_or(false)
        {
            continue;
        }
        listed = true;
        if !digest_matches {
            continue;
        }
        if file.yanked {
            yanked_match = true;
            continue;
        }
        if tags_compatible(target, &file.filename) {
            candidates.push(file);
        }
    }
    // Identical digests are identical bytes; filename spellings that
    // expand to the same approved artifact are not ambiguity.
    let digests: BTreeSet<&str> = candidates
        .iter()
        .filter_map(|file| file.sha256.as_deref())
        .collect();
    match digests.len() {
        1 => candidates
            .into_iter()
            .min_by(|a, b| a.filename.cmp(&b.filename))
            .ok_or_else(|| "no candidate wheel".to_owned()),
        0 => Err(if yanked_match {
            "pinned wheel is yanked on the approved index".into()
        } else if sdist_match && !listed {
            "pinned artifact is a source distribution; guarded installation installs wheels only"
                .into()
        } else if listed {
            "approved index lists no non-yanked wheel for this pin with a pinned SHA-256 \
             compatible with the target (replaced or relisted artifacts refuse)"
                .into()
        } else {
            "approved index lists no wheel for the pinned name and version".into()
        }),
        _ => Err(
            "several target-compatible wheels match different pinned hashes; pin the exact \
             target artifact hash"
                .into(),
        ),
    }
}

/// Rank wheel tag specificity: platform-specific beats `any`, an ABI
/// beats `none`, implementation tags beat generic `py`, and a higher
/// manylinux/musllinux/macosx floor beats a lower one.
fn tag_specificity(filename: &str) -> u32 {
    let Some((_, _, python, abi, platform)) = wheel_tags(filename) else {
        return 0;
    };
    let mut score = 0;
    if platform.iter().any(|tag| tag != "any") {
        score += 100;
    }
    if abi.iter().any(|tag| tag != "none") {
        score += 40;
    }
    if python
        .iter()
        .any(|tag| tag.starts_with("cp") || tag.starts_with("pp"))
    {
        score += 10;
    }
    for tag in &platform {
        for prefix in ["manylinux_", "musllinux_", "macosx_"] {
            if let Some(rest) = tag.strip_prefix(prefix) {
                let mut parts = rest.split('_');
                if let (Some(major), Some(minor)) = (
                    parts.next().and_then(|part| part.parse::<u32>().ok()),
                    parts.next().and_then(|part| part.parse::<u32>().ok()),
                ) {
                    score += major * 2 + minor.min(1);
                }
            }
        }
    }
    score
}

struct Acquired {
    filename: String,
    sha256: String,
    upload_time: Option<GoTime>,
    bytes: Vec<u8>,
    report: zoli_inspect::Report,
}

/// Dispatch a guarded pip invocation.
pub fn run_pip(cli: &Cli, args: &[String]) -> Result<u8> {
    if let Some(result) = nested("pip", args) {
        return result;
    }
    install(cli, args)
}

/// One exact distribution pin: name, version and approved SHA-256
/// digests. `exact_files` (Poetry lock) additionally binds filename
/// to digest, so tag priority chooses among locked files only.
#[derive(Debug, Clone)]
pub(crate) struct Pin {
    pub name: String,
    pub version: String,
    pub sha256: Vec<String>,
    pub exact_files: Option<Vec<(String, String)>>,
}

impl Pin {
    fn identity(&self, index: &str, sha256: &str) -> Identity {
        Identity {
            ecosystem: "PyPI".into(),
            name: self.name.clone(),
            version: self.version.clone(),
            registry: index.to_owned(),
            sha256: sha256.to_owned(),
            ..Default::default()
        }
    }
}

/// Parse a complete strict hash-pinned requirements file into pins.
pub(crate) fn pins_from_requirements(text: &str, index: &str, tool: &str) -> Result<Vec<Pin>> {
    let requirements = Requirements::parse(text, index)?;
    let pins = requirements.complete_pins().map_err(|_| {
        let gaps = requirements
            .gaps
            .iter()
            .map(|gap| format!("line {}: {}", gap.line, gap.reason))
            .collect::<Vec<_>>()
            .join("; ");
        usage(format!(
            "guarded {tool} requires a complete hash-pinned requirements file; gaps: {gaps}"
        ))
    })?;
    Ok(pins
        .iter()
        .map(|pin| Pin {
            name: pin.identity.name.clone(),
            version: pin.identity.version.clone(),
            sha256: pin.sha256.clone(),
            exact_files: None,
        })
        .collect())
}

/// Index selection: only destinations already approved in Zoli
/// configuration (public PyPI implicit). A requested `--index-url`
/// selects among them; it can never authorize a new origin.
pub(crate) fn approved_index(config: &config::Config, requested: Option<&str>) -> Result<String> {
    let mut approved = vec![canonical_index_url("https://pypi.org")?];
    for entry in config.registries.pypi_entries()? {
        let canonical = canonical_index_url(&entry.url)?;
        if !approved.contains(&canonical) {
            approved.push(canonical);
        }
    }
    match requested {
        Some(url) => {
            let canonical = canonical_index_url(url)
                .map_err(|_| usage("--index-url is not a valid HTTPS index base"))?;
            if !approved.contains(&canonical) {
                return Err(usage(format!(
                    "--index-url {canonical} is not approved in Zoli configuration; refusing"
                )));
            }
            Ok(canonical)
        }
        None if approved.len() == 2 => Ok(approved[1].clone()),
        None => Ok(approved[0].clone()),
    }
}

/// Everything an adapter must prove before its tool may start.
pub(crate) struct GuardSpec {
    pub adapter: &'static str,
    pub index: String,
    pub pins: Vec<Pin>,
    pub root_extras: Vec<(String, String)>,
    /// Extras applied to every pin whose wheel provides them
    /// (Poetry project extras).
    pub selected_extras: Vec<String>,
    /// Inputs captured by the adapter before it read them, so the
    /// assessed pins and the bound bytes cannot diverge.
    pub inputs: Option<Inputs>,
    pub allow_prereleases: bool,
    pub target: TargetEnvironment,
    /// Pinned input files bound to the approval (config is added).
    pub input_paths: Vec<PathBuf>,
    pub primary_input: PathBuf,
    pub limitations: Vec<&'static str>,
}

/// Approved bytes and state ready for the final recheck.
pub(crate) struct Prepared {
    pub private: tempfile::TempDir,
    pub wheelhouse: PathBuf,
    pub approved_requirements: PathBuf,
    pub home: PathBuf,
    pub adapter: &'static str,
    pub index: String,
    pub package_count: usize,
    /// Approved wheel filename per normalized package name.
    pub filenames: BTreeMap<String, String>,
    pub digests: BTreeMap<String, String>,
    report: PipAssessment,
    acquired: BTreeMap<String, Acquired>,
    client: PythonIndexClient,
    config: config::Config,
    inputs: Inputs,
    pins: Vec<Pin>,
    hours: u64,
}

pub(crate) enum PrepareOutcome {
    Ready(Box<Prepared>),
    Blocked(u8),
}

pub(crate) enum AuthorizeOutcome {
    Approved,
    Blocked(u8),
}

/// Assess the exact pinned set and build the private wheelhouse.
/// Nothing here starts the adapter's tool.
pub(crate) fn prepare(cli: &Cli, spec: GuardSpec) -> Result<PrepareOutcome> {
    let started = Instant::now();
    if cli.json {
        return Err(usage(
            "wrap preserves tool stdout; use audit.jsonl for structured reports instead of --json",
        ));
    }
    let home = config::Config::home()?;
    let inputs = match spec.inputs {
        Some(inputs) => {
            inputs.verify()?;
            inputs
        }
        None => {
            let mut input_paths = spec.input_paths.clone();
            input_paths.push(home.join("config.json"));
            Inputs::capture(&input_paths)?
        }
    };
    let (_, config) = config::Config::load()?;
    // The adapter resolved the index from this same configuration;
    // re-validate so a config change cannot smuggle a new origin.
    let index = approved_index(&config, Some(&spec.index))?;
    ensure!(
        index == spec.index,
        "approved index changed during assessment; run again"
    );
    let pins = &spec.pins;
    ensure!(!pins.is_empty(), "guarded installation has no pins");
    let pinned_names: BTreeSet<&str> = pins.iter().map(|pin| pin.name.as_str()).collect();
    ensure!(
        pinned_names.len() == pins.len(),
        "pinned set contains duplicate package names"
    );
    for (name, _) in &spec.root_extras {
        if !pinned_names.contains(name.as_str()) {
            return Err(usage(format!(
                "root extra names {name}, which is not in the pinned set"
            )));
        }
    }
    let target = &spec.target;
    let hours = config.policy.min_publish_age_hours.unwrap_or(24);
    let client = PythonIndexClient::new(config.registries.pypi_entries()?)?;

    let key = config.key()?;
    let snapshot = Store::new(home.clone()).load(&key)?;
    let manifest = snapshot.verify(&key)?;
    let initial_time = GoTime::now();
    let initial_quality = quality(&manifest, &initial_time)?;
    let feed_usable = decide(
        Evidence {
            verdict: Some(&initial_quality),
            manifest: Some(&manifest),
            require_feed: true,
            ..Default::default()
        },
        mode(cli),
        suspicious(cli, config.policy.suspicious),
        &initial_time,
    )
    .exit_code
        == 0;

    // Acquire and inspect each exact wheel. A stale/degraded feed
    // prevents acquisition entirely, as in the npm guard.
    let mut acquired: BTreeMap<String, Acquired> = BTreeMap::new();
    let mut errors: BTreeMap<String, String> = BTreeMap::new();
    if feed_usable {
        for pin in pins {
            let name = pin.name.clone();
            let identity = pin.identity(&index, "");
            let outcome = (|| -> Result<Acquired> {
                let files = client.list_files(&identity)?;
                let file = choose_file(
                    &files,
                    &name,
                    &pin.version,
                    &pin.sha256,
                    pin.exact_files.as_deref(),
                    target,
                )
                .map_err(|reason| anyhow::anyhow!(reason))?;
                let bytes = client.acquire_wheel_url(
                    &identity,
                    &file.filename,
                    &file.url,
                    &pin.sha256,
                    config.analysis.max_artifact_bytes,
                )?;
                let digest = sha256(&bytes);
                let report = super::worker::inspect_named(
                    &bytes,
                    pin.identity(&index, &digest),
                    Some(&file.filename),
                    &config.analysis,
                );
                Ok(Acquired {
                    filename: file.filename.clone(),
                    sha256: digest,
                    upload_time: file.upload_time.clone(),
                    bytes,
                    report,
                })
            })();
            match outcome {
                Ok(item) => {
                    acquired.insert(name, item);
                }
                Err(error) => {
                    errors.insert(name, format!("{error:#}"));
                }
            }
        }
    }

    // Complete dependency selection over the acquired set. Roots are
    // every pin; extras come from the adapter and propagation.
    let selection = if acquired.len() == pins.len() {
        let distributions: Vec<SelectedDistribution> = pins
            .iter()
            .map(|pin| {
                let item = &acquired[&pin.name];
                match &item.report.wheel {
                    Some(wheel) => SelectedDistribution {
                        name: wheel.metadata_name.clone(),
                        version: wheel.metadata_version_value.clone(),
                        filename: Some(item.filename.clone()),
                        sha256: Some(item.sha256.clone()),
                        metadata_version: Some(wheel.metadata_version.clone()),
                        requires_python: wheel.requires_python.clone(),
                        requires_dist: Some(wheel.requires_dist.clone()),
                        provides_extra: Some(wheel.provides_extra.clone()),
                        python_tags: wheel.python_tags.clone(),
                        abi_tags: wheel.abi_tags.clone(),
                        platform_tags: wheel.platform_tags.clone(),
                    },
                    None => SelectedDistribution {
                        name: pin.name.clone(),
                        version: pin.version.clone(),
                        filename: Some(item.filename.clone()),
                        sha256: Some(item.sha256.clone()),
                        metadata_version: None,
                        requires_python: None,
                        requires_dist: None,
                        provides_extra: None,
                        python_tags: vec![],
                        abi_tags: vec![],
                        platform_tags: vec![],
                    },
                }
            })
            .collect();
        let roots: Vec<RootRequest> = pins
            .iter()
            .map(|pin| RootRequest {
                name: pin.name.clone(),
                extras: {
                    let mut extras: Vec<String> = spec
                        .root_extras
                        .iter()
                        .filter(|(name, _)| name == &pin.name)
                        .map(|(_, extra)| extra.clone())
                        .collect();
                    if let Some(wheel) = &acquired[&pin.name].report.wheel {
                        for extra in &spec.selected_extras {
                            if wheel.provides_extra.iter().any(|provided| {
                                zoli_pms::selection::normalize_extra(provided)
                                    == zoli_pms::selection::normalize_extra(extra)
                            }) {
                                extras.push(extra.clone());
                            }
                        }
                    }
                    extras
                },
            })
            .collect();
        Some(evaluate(
            target,
            &roots,
            &distributions,
            SelectionOptions {
                allow_prereleases: spec.allow_prereleases,
            },
        ))
    } else {
        None
    };
    let selection_complete = selection.as_ref().is_some_and(|report| report.complete);

    let now = GoTime::now();
    let mut nodes: Vec<PipNode> = Vec::new();
    for pin in pins {
        let name = pin.name.clone();
        let item = acquired.get(&name);
        let identity = pin.identity(
            &index,
            item.map(|item| item.sha256.as_str()).unwrap_or_default(),
        );
        let verdict = zoli_intel::query::query(identity, &manifest, &snapshot.records, &now).ok();
        let local = item.map(|item| item.report.clone());
        let mut decision = decide(
            Evidence {
                verdict: verdict.as_ref(),
                manifest: Some(&manifest),
                local: local.as_ref(),
                require_feed: verdict.is_some(),
                require_local: true,
                gaps: item.is_none(),
            },
            mode(cli),
            suspicious(cli, config.policy.suspicious),
            &now,
        );
        let error = errors.get(&name).cloned();
        if error.is_some() {
            decision = Decision {
                action: Action::Block,
                complete: false,
                exit_code: 1,
                reasons: vec!["artifact_acquisition_failed".into()],
            };
        }
        let published_at = item.and_then(|item| item.upload_time.clone());
        if item.is_some() {
            guard::apply_age(&mut decision, published_at.as_ref(), hours, &now);
        }
        nodes.push(PipNode {
            name,
            version: pin.version.clone(),
            filename: item.map(|item| item.filename.clone()),
            sha256: item.map(|item| item.sha256.clone()),
            pinned_sha256: pin.sha256.clone(),
            feed_verdict: verdict,
            local_analysis: local,
            decision,
            error,
            age_evidence: published_at
                .as_ref()
                .map(|_| "index_upload_time".to_owned()),
            published_at,
        });
    }
    let feed_quality = quality(&manifest, &now)?;
    let base = decide(
        Evidence {
            verdict: Some(&feed_quality),
            manifest: Some(&manifest),
            require_feed: true,
            gaps: !selection_complete,
            ..Default::default()
        },
        mode(cli),
        suspicious(cli, config.policy.suspicious),
        &now,
    );
    let report = PipAssessment {
        schema: 1,
        scope: format!("{}_install_assessment", spec.adapter),
        time: now,
        mode: mode(cli),
        suspicious_policy: suspicious(cli, config.policy.suspicious),
        sequence: manifest.sequence,
        record_count: manifest.record_count,
        freshness: feed_quality.freshness,
        feed_provenance: FeedProvenance::new(&snapshot, &manifest),
        index: index.clone(),
        target: target.clone(),
        requirements_sha256: sha256(&inputs.bytes(&spec.primary_input)?),
        inputs: inputs.digests(),
        decision: aggregate_pip(base, &nodes, selection_complete),
        packages: nodes,
        selection,
        elapsed_ms: started.elapsed().as_millis(),
        limitations: spec.limitations.clone(),
    };
    output::guard_report(&report, &home)?;
    if report.decision.exit_code != 0 {
        return Ok(PrepareOutcome::Blocked(report.decision.exit_code));
    }
    inputs.verify()?;

    // Private approved wheelhouse: only assessed bytes, under their
    // exact filenames, plus a generated hash-pinned requirements file
    // naming the approved digests (never the user's file, so the tool
    // sees exactly the assessed set).
    let private = tempfile::Builder::new()
        .prefix(&format!("zoli-{}-", spec.adapter))
        .tempdir()?;
    let wheelhouse = private.path().join("wheelhouse");
    std::fs::create_dir(&wheelhouse)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&wheelhouse, std::fs::Permissions::from_mode(0o700))?;
    }
    let mut approved_requirements = String::new();
    let mut filenames = BTreeMap::new();
    let mut digests = BTreeMap::new();
    for pin in pins {
        let item = &acquired[&pin.name];
        std::fs::write(wheelhouse.join(&item.filename), &item.bytes)?;
        approved_requirements.push_str(&format!(
            "{}=={} --hash=sha256:{}\n",
            pin.name, pin.version, item.sha256
        ));
        filenames.insert(pin.name.clone(), item.filename.clone());
        digests.insert(pin.name.clone(), item.sha256.clone());
    }
    let approved_path = private.path().join("requirements.txt");
    std::fs::write(&approved_path, approved_requirements)?;
    Ok(PrepareOutcome::Ready(Box::new(Prepared {
        private,
        wheelhouse,
        approved_requirements: approved_path,
        home,
        adapter: spec.adapter,
        index,
        package_count: pins.len(),
        filenames,
        digests,
        report,
        acquired,
        client,
        config,
        inputs,
        pins: spec.pins,
        hours,
    })))
}

/// Final recheck immediately before the tool starts: inputs and
/// config unchanged, feed reloaded and verdicts re-decided at the
/// final clock, every wheel still listed non-yanked with its approved
/// digest, and wheelhouse bytes still hash to the pins. The
/// authorization record is audited before the tool runs.
pub(crate) fn authorize(
    cli: &Cli,
    prepared: &mut Prepared,
    extra: serde_json::Value,
) -> Result<AuthorizeOutcome> {
    prepared.inputs.verify()?;
    refresh(
        cli,
        &prepared.config,
        &prepared.home,
        &mut prepared.report,
        prepared.hours,
        &prepared.acquired,
        prepared.adapter,
    )?;
    output::guard_report(&prepared.report, &prepared.home)?;
    if prepared.report.decision.exit_code != 0 {
        return Ok(AuthorizeOutcome::Blocked(
            prepared.report.decision.exit_code,
        ));
    }
    for pin in &prepared.pins {
        let item = &prepared.acquired[&pin.name];
        let files = prepared
            .client
            .list_files(&pin.identity(&prepared.index, ""))?;
        let still = files.iter().any(|file| {
            file.filename == item.filename
                && !file.yanked
                && file.sha256.as_deref() == Some(item.sha256.as_str())
        });
        ensure!(
            still,
            "{} changed on the approved index during assessment (yanked or relisted); run again",
            pin.name
        );
        let bytes = read_bounded(
            &prepared.wheelhouse.join(&item.filename),
            prepared.config.analysis.max_artifact_bytes,
        )?;
        ensure!(
            sha256(&bytes) == item.sha256,
            "approved wheelhouse bytes changed for {}",
            pin.name
        );
    }
    prepared.inputs.verify()?;
    let mut authorization = json!({
        "schema": 1,
        "scope": format!("{}_install_authorization", prepared.adapter),
        "time": GoTime::now(),
        "input_sha256": prepared.inputs.digest()?,
        "requirements_sha256": prepared.report.requirements_sha256,
        "sequence": prepared.report.sequence,
        "manifest_sha256": prepared.report.feed_provenance.manifest_sha256,
        "index": prepared.index,
        "min_publish_age_hours": prepared.hours,
        "python_full_version": prepared.report.target.python_full_version,
        "platform_tags": prepared.report.target.platform_tags,
        "package_count": prepared.report.packages.len(),
        "wheelhouse": "private_approved_wheels_only",
    });
    if let (Some(object), Some(extra)) = (authorization.as_object_mut(), extra.as_object()) {
        for (key, value) in extra {
            object.insert(key.clone(), value.clone());
        }
    }
    output::audit(&prepared.home, &serde_json::to_vec(&authorization)?)?;
    prepared.inputs.verify()?;
    Ok(AuthorizeOutcome::Approved)
}

/// Audit the tool's exit status after it finishes.
pub(crate) fn audit_exit(home: &Path, adapter: &str, exit_code: u8) -> Result<()> {
    output::audit(
        home,
        &serde_json::to_vec(&json!({
            "schema": 1,
            "scope": format!("{adapter}_install_exit"),
            "time": GoTime::now(),
            "exit_code": exit_code,
        }))?,
    )
}

fn install(cli: &Cli, args: &[String]) -> Result<u8> {
    let parsed = parse_args(args)?;
    let requirements_path = parsed
        .requirements
        .canonicalize()
        .with_context(|| format!("cannot read {}", parsed.requirements.display()))?;
    let home = config::Config::home()?;
    let (_, config) = config::Config::load()?;
    let index = approved_index(&config, parsed.index_url.as_deref())?;
    let inputs = Inputs::capture(&[requirements_path.clone(), home.join("config.json")])?;
    let requirements_text = String::from_utf8(inputs.bytes(&requirements_path)?)
        .context("requirements must be UTF-8")?;
    let pins = pins_from_requirements(&requirements_text, &index, "pip")?;

    // Probe pip's own interpreter before assessment: unsupported pip
    // majors refuse before any acquisition.
    let probe_dir = tempfile::Builder::new().prefix("zoli-pip-").tempdir()?;
    let pip_config = probe_dir.path().join("pip.conf");
    std::fs::write(&pip_config, b"")?;
    let pip = guard::executable("pip", &home)?;
    let interpreter = probe(&pip, &pip_config, &home)?;

    let mut prepared = match prepare(
        cli,
        GuardSpec {
            adapter: "pip",
            index,
            pins,
            root_extras: parsed.root_extras.clone(),
            selected_extras: vec![],
            inputs: Some(inputs),
            allow_prereleases: parsed.allow_prereleases,
            target: interpreter.target.clone(),
            input_paths: vec![requirements_path.clone()],
            primary_input: requirements_path,
            limitations: vec![
                "Only the exact hash-pinned wheel set was assessed; no resolver ran",
                "Publish age uses the index upload-time bound to the pinned digest; indexes without PEP 691 upload-time evidence block",
                "No package code executed during assessment; installed code runs later with normal user permissions",
                "A direct unwrapped pip or python -m pip invocation is outside this guard",
            ],
        },
    )? {
        PrepareOutcome::Ready(prepared) => prepared,
        PrepareOutcome::Blocked(code) => return Ok(code),
    };
    // pip's private empty config lives beside the wheelhouse.
    let pip_config = prepared.private.path().join("pip.conf");
    std::fs::write(&pip_config, b"")?;
    match authorize(
        cli,
        &mut prepared,
        json!({
            "pip_version": interpreter.pip_version,
            "target": parsed.target.as_ref().map(|path| path.display().to_string()),
        }),
    )? {
        AuthorizeOutcome::Approved => {}
        AuthorizeOutcome::Blocked(code) => return Ok(code),
    }
    eprintln!(
        "zoli: approved {} distributions; pip installs offline from a private wheelhouse (minimum age {}h)",
        prepared.package_count, prepared.hours
    );
    let mut command = Command::new(&interpreter.pip);
    sanitised(&mut command, &pip_config);
    command
        .arg("install")
        .arg("--no-index")
        .arg("--find-links")
        .arg(&prepared.wheelhouse)
        .args([
            "--require-hashes",
            "--no-deps",
            "--only-binary=:all:",
            "--no-cache-dir",
            "--force-reinstall",
            // --target otherwise keeps pre-existing files and only
            // warns; approved bytes must replace what is there. The
            // pinned requirements and offline wheelhouse leave the
            // resolver nothing newer to select.
            "--upgrade",
            "--disable-pip-version-check",
            "--no-input",
        ])
        .args(&parsed.verbosity)
        .arg("-r")
        .arg(&prepared.approved_requirements);
    if let Some(target_dir) = &parsed.target {
        command.arg("--target").arg(target_dir);
    }
    let status = command
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()?;
    let exit_code = guard::code(status);
    audit_exit(&prepared.home, "pip", exit_code)?;
    Ok(exit_code)
}

/// Reload verified intelligence and re-decide every node at the final
/// clock, mirroring the npm guard's release refresh.
fn refresh(
    cli: &Cli,
    config: &config::Config,
    home: &Path,
    report: &mut PipAssessment,
    hours: u64,
    acquired: &BTreeMap<String, Acquired>,
    adapter: &str,
) -> Result<()> {
    let key = config.key()?;
    let snapshot = Store::new(home.into()).load(&key)?;
    let manifest = snapshot.verify(&key)?;
    let now = GoTime::now();
    for node in &mut report.packages {
        let item = acquired.get(&node.name);
        let identity = Identity {
            ecosystem: "PyPI".into(),
            name: node.name.clone(),
            version: node.version.clone(),
            registry: report.index.clone(),
            sha256: node.sha256.clone().unwrap_or_default(),
            ..Default::default()
        };
        let verdict = zoli_intel::query::query(identity, &manifest, &snapshot.records, &now)?;
        node.decision = decide(
            Evidence {
                verdict: Some(&verdict),
                manifest: Some(&manifest),
                local: node.local_analysis.as_ref(),
                require_feed: true,
                require_local: true,
                gaps: item.is_none(),
            },
            mode(cli),
            suspicious(cli, config.policy.suspicious),
            &now,
        );
        if item.is_some() {
            guard::apply_age(&mut node.decision, node.published_at.as_ref(), hours, &now);
        }
        node.feed_verdict = Some(verdict);
    }
    let selection_complete = report
        .selection
        .as_ref()
        .is_some_and(|selection| selection.complete);
    let verdict = quality(&manifest, &now)?;
    let base = decide(
        Evidence {
            verdict: Some(&verdict),
            manifest: Some(&manifest),
            require_feed: true,
            gaps: !selection_complete,
            ..Default::default()
        },
        mode(cli),
        suspicious(cli, config.policy.suspicious),
        &now,
    );
    report.decision = aggregate_pip(base, &report.packages, selection_complete);
    report.feed_provenance = FeedProvenance::new(&snapshot, &manifest);
    report.sequence = manifest.sequence;
    report.record_count = manifest.record_count;
    report.freshness = verdict.freshness;
    report.time = now;
    report.scope = format!("{adapter}_install_release");
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn target() -> TargetEnvironment {
        TargetEnvironment {
            python_version: "3.12".into(),
            python_full_version: "3.12.4".into(),
            implementation_name: "cpython".into(),
            implementation_version: "3.12.4".into(),
            implementation_tag: "cp".into(),
            os_name: "posix".into(),
            sys_platform: "linux".into(),
            platform_machine: "x86_64".into(),
            platform_system: "Linux".into(),
            platform_release: String::new(),
            platform_version: String::new(),
            platform_python_implementation: "CPython".into(),
            abi_tags: vec!["cp312".into()],
            platform_tags: vec!["linux_x86_64".into(), "manylinux_2_35_x86_64".into()],
        }
    }
    fn file(filename: &str, digest: &str, yanked: bool) -> IndexFile {
        IndexFile {
            filename: filename.into(),
            url: format!("https://pypi.org/packages/{filename}"),
            sha256: Some(digest.into()),
            yanked,
            upload_time: None,
        }
    }

    #[test]
    fn argument_surface_refuses_everything_unguarded() {
        let ok = parse_args(&[
            "install".into(),
            "-r".into(),
            "requirements.txt".into(),
            "--target".into(),
            "vendor".into(),
        ])
        .unwrap();
        assert_eq!(ok.target.as_deref(), Some(Path::new("vendor")));
        for args in [
            vec!["list"],
            vec!["install", "fixture==1.0"],
            vec![
                "install",
                "-r",
                "r.txt",
                "--extra-index-url",
                "https://x.invalid",
            ],
            vec!["install", "-r", "r.txt", "-e", "."],
            vec!["install", "-r", "r.txt", "--platform", "win_amd64"],
            vec!["install", "-r", "r.txt", "--no-binary", ":all:"],
            vec!["install", "-r", "r.txt", "-c", "constraints.txt"],
            vec!["install", "--target", "vendor"],
        ] {
            let owned: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
            assert!(parse_args(&owned).is_err(), "{args:?}");
        }
    }

    #[test]
    fn file_choice_binds_digest_yanked_and_sdist() {
        let digest = "a".repeat(64);
        let other = "b".repeat(64);
        let target = target();
        let files = vec![
            file("fixture-1.0-py3-none-any.whl", &digest, false),
            file("fixture-1.0.tar.gz", &other, false),
        ];
        let chosen = choose_file(
            &files,
            "fixture",
            "1.0",
            std::slice::from_ref(&digest),
            None,
            &target,
        )
        .unwrap();
        assert_eq!(chosen.filename, "fixture-1.0-py3-none-any.whl");
        // Replaced/relisted: same filename, different digest.
        assert!(
            choose_file(
                &files,
                "fixture",
                "1.0",
                std::slice::from_ref(&other),
                None,
                &target,
            )
            .is_err()
        );
        // Yanked pinned file refuses even though the digest matches.
        let yanked = vec![file("fixture-1.0-py3-none-any.whl", &digest, true)];
        assert!(
            choose_file(
                &yanked,
                "fixture",
                "1.0",
                std::slice::from_ref(&digest),
                None,
                &target,
            )
            .unwrap_err()
            .contains("yanked")
        );
        // Two compatible digests are ambiguous, never pip's choice.
        let ambiguous = vec![
            file("fixture-1.0-py3-none-any.whl", &digest, false),
            file(
                "fixture-1.0-cp312-cp312-manylinux_2_17_x86_64.whl",
                &other,
                false,
            ),
        ];
        assert!(
            choose_file(
                &ambiguous,
                "fixture",
                "1.0",
                &[digest.clone(), other],
                None,
                &target,
            )
            .is_err()
        );
        // Incompatible platform wheel does not satisfy the pin.
        let foreign = vec![file(
            "fixture-1.0-cp312-cp312-win_amd64.whl",
            &digest,
            false,
        )];
        assert!(
            choose_file(
                &foreign,
                "fixture",
                "1.0",
                std::slice::from_ref(&digest),
                None,
                &target,
            )
            .is_err()
        );
    }
}
