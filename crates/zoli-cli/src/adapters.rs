//! Guarded uv, Poetry and pipx adapters (Phase 3 milestone 5).
//!
//! Each adapter reuses the pip guard core in [`super::pip_guard`]:
//! complete pinned set, approved-index acquisition bound to pinned
//! SHA-256, wheel inspection, signed-feed and publish-age policy,
//! complete selection for the probed target, private approved
//! wheelhouse, final input/feed/index/wheelhouse recheck and audit
//! before the tool starts. The tool then runs offline against only
//! the approved bytes, with its configuration, cache and environment
//! sanitised or redirected into the invocation-private directory.
//! Everything outside each narrow supported surface refuses as a
//! usage error before the tool starts.

use super::{Cli, config, guard, pip_guard};
use anyhow::{Context, Result, ensure};
use pip_guard::{
    AuthorizeOutcome, GuardSpec, Inputs, Pin, PrepareOutcome, approved_index, audit_exit,
    authorize, child_path, nested, pins_from_requirements, prepare, probe_python, python_for,
    sanitise, usage,
};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use zoli_pms::{
    poetry::PoetryProject,
    selection::{TargetEnvironment, normalize_extra, normalize_name},
};
use zoli_proxy::python::canonical_index_url;

macro_rules! ensure_usage {
    ($cond:expr, $($arg:tt)*) => {
        if !($cond) {
            return Err(usage(format!($($arg)*)));
        }
    };
}

const PYTHON_KEYS: &[&str] = &[
    "pythonpath",
    "pythonstartup",
    "pythonhome",
    "pythonuserbase",
    "virtual_env",
    "conda_prefix",
    "conda_default_env",
];

/// Split `--flag=value` and fetch flag values, mirroring pip parsing.
struct ArgReader<'a> {
    args: std::slice::Iter<'a, String>,
}

impl<'a> ArgReader<'a> {
    fn new(args: &'a [String]) -> Self {
        Self { args: args.iter() }
    }
    fn next(&mut self) -> Option<(&'a str, Option<String>)> {
        let arg = self.args.next()?;
        match arg.split_once('=') {
            Some((flag, value)) if flag.starts_with("--") => (flag, Some(value.to_owned())),
            _ => (arg.as_str(), None),
        }
        .into()
    }
    fn value(&mut self, flag: &str, inline: Option<String>) -> Result<String> {
        match inline {
            Some(value) if !value.is_empty() => Ok(value),
            _ => self
                .args
                .next()
                .cloned()
                .ok_or_else(|| usage(format!("{flag} requires a value"))),
        }
    }
    fn no_value(&self, flag: &str, inline: &Option<String>) -> Result<()> {
        if inline.is_some() {
            return Err(usage(format!("{flag} takes no value")));
        }
        Ok(())
    }
}

fn tool_version(program: &Path, home: &Path) -> Result<String> {
    let mut command = Command::new(program);
    sanitise(
        &mut command,
        &["uv_", "pip_", "pipx_", "poetry_"],
        PYTHON_KEYS,
    );
    let output = command
        .arg("--version")
        .env("PATH", child_path(home))
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("cannot run {}", program.display()))?;
    ensure!(
        output.status.success(),
        "{} --version failed",
        program.display()
    );
    let text = String::from_utf8(output.stdout).context("tool --version is not UTF-8")?;
    Ok(text.trim().to_owned())
}

fn version_triple(text: &str) -> Option<(u64, u64, u64)> {
    text.split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .filter(|part| part.matches('.').count() >= 2)
        .find_map(|part| {
            let mut fields = part.split('.');
            Some((
                fields.next()?.parse().ok()?,
                fields.next()?.parse().ok()?,
                fields
                    .next()?
                    .chars()
                    .take_while(char::is_ascii_digit)
                    .collect::<String>()
                    .parse()
                    .ok()?,
            ))
        })
}

fn check_uv_version(program: &Path, home: &Path) -> Result<String> {
    let text = tool_version(program, home)?;
    let (major, minor, _) = version_triple(&text)
        .with_context(|| format!("unexpected uv --version output: {text:?}"))?;
    ensure!(
        major == 0 && (8..=13).contains(&minor),
        "this install guard is validated for uv 0.8-0.13 (locally 0.13.16); {text} refuses execution"
    );
    Ok(text)
}

fn resolve_python(spec: &str, home: &Path) -> Result<PathBuf> {
    // Never canonicalize: a venv interpreter is a symlink to the base
    // Python, and resolving it would lose the venv target.
    if spec.contains('/') {
        let path = PathBuf::from(spec);
        let path = if path.is_absolute() {
            path
        } else {
            std::env::current_dir()?.join(path)
        };
        ensure!(
            path.is_file(),
            "--python {spec:?} is not an existing interpreter file"
        );
        return Ok(path);
    }
    let skip = zoli_shell::ci_directory(home);
    let path = std::env::var_os("PATH").context("PATH is required to locate --python")?;
    for dir in std::env::split_paths(&path) {
        if !dir.is_absolute() || dir == skip {
            continue;
        }
        let candidate = dir.join(spec);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    anyhow::bail!("--python {spec:?} not found on an absolute PATH entry")
}

fn root_extra(text: &str) -> Result<(String, String)> {
    let (name, extra) = text
        .split_once(':')
        .filter(|(name, extra)| !name.is_empty() && !extra.is_empty())
        .ok_or_else(|| usage("--root-extra expects name:extra"))?;
    Ok((normalize_name(name), extra.to_owned()))
}

fn load_pins(
    requirements: &Path,
    index: &str,
    tool: &str,
    home: &Path,
) -> Result<(Vec<Pin>, Inputs, PathBuf)> {
    let path = requirements
        .canonicalize()
        .with_context(|| format!("cannot read {}", requirements.display()))?;
    let inputs = Inputs::capture(&[path.clone(), home.join("config.json")])?;
    let text = String::from_utf8(inputs.bytes(&path)?).context("requirements must be UTF-8")?;
    let pins = pins_from_requirements(&text, index, tool)?;
    Ok((pins, inputs, path))
}

// ---------------------------------------------------------------- uv

#[derive(Default)]
struct UvArgs {
    requirements: Option<PathBuf>,
    target: Option<PathBuf>,
    python: Option<String>,
    system: bool,
    break_system_packages: bool,
    index_url: Option<String>,
    root_extras: Vec<(String, String)>,
    allow_prereleases: bool,
    verbosity: Vec<String>,
}

fn parse_uv(args: &[String]) -> Result<UvArgs> {
    if args.first().map(String::as_str) != Some("pip")
        || args.get(1).map(String::as_str) != Some("install")
    {
        return Err(usage(
            "guarded uv supports `uv pip install -r requirements.txt` only; \
             `uv sync`, `uv add`, `uv tool` and other uv commands are refused",
        ));
    }
    let mut parsed = UvArgs::default();
    let mut reader = ArgReader::new(&args[2..]);
    while let Some((flag, inline)) = reader.next() {
        match flag {
            "-r" | "--requirements" => {
                ensure_usage!(
                    parsed.requirements.is_none(),
                    "guarded uv accepts exactly one requirements file"
                );
                parsed.requirements = Some(PathBuf::from(reader.value(flag, inline)?));
            }
            "-t" | "--target" => {
                ensure_usage!(parsed.target.is_none(), "--target given twice");
                parsed.target = Some(PathBuf::from(reader.value(flag, inline)?));
            }
            "-p" | "--python" => {
                ensure_usage!(parsed.python.is_none(), "--python given twice");
                parsed.python = Some(reader.value(flag, inline)?);
            }
            "--system" => {
                reader.no_value(flag, &inline)?;
                parsed.system = true;
            }
            "--break-system-packages" => {
                reader.no_value(flag, &inline)?;
                parsed.break_system_packages = true;
            }
            "-i" | "--index-url" => {
                ensure_usage!(parsed.index_url.is_none(), "--index-url given twice");
                parsed.index_url = Some(reader.value(flag, inline)?);
            }
            "--root-extra" => parsed
                .root_extras
                .push(root_extra(&reader.value(flag, inline)?)?),
            "--prerelease" => {
                let value = reader.value(flag, inline)?;
                ensure_usage!(
                    value == "allow",
                    "guarded uv accepts only --prerelease allow"
                );
                parsed.allow_prereleases = true;
            }
            "--only-binary" => {
                ensure_usage!(
                    reader.value(flag, inline)? == ":all:",
                    "guarded uv installs wheels only; --only-binary must be :all:"
                );
            }
            // Redundant with the invocation Zoli constructs.
            "--offline" | "--no-cache" | "-n" | "--no-config" | "--no-index"
            | "--require-hashes" | "--no-deps" | "--no-progress" => {
                reader.no_value(flag, &inline)?;
            }
            "-q" | "--quiet" | "-v" | "--verbose" => parsed.verbosity.push(flag.to_owned()),
            _ => {
                return Err(usage(format!(
                    "guarded uv refuses {flag:?}: only `uv pip install -r requirements.txt` \
                     with --target, --python, --system, an already-approved --index-url, \
                     --root-extra, --prerelease allow and -q/-v is supported; specs, \
                     editable/URL/VCS sources, extra indexes, find-links, constraints, \
                     platform/python-version overrides and resolver controls refuse"
                )));
            }
        }
    }
    ensure_usage!(
        parsed.requirements.is_some(),
        "guarded uv requires -r requirements.txt (hash-pinned)"
    );
    ensure_usage!(
        !(parsed.system && parsed.target.is_some()),
        "--system and --target cannot be combined"
    );
    ensure_usage!(
        !parsed.break_system_packages || parsed.system,
        "--break-system-packages requires --system"
    );
    Ok(parsed)
}

/// Dispatch a guarded uv invocation.
pub fn run_uv(cli: &Cli, args: &[String]) -> Result<u8> {
    if let Some(result) = nested("uv", args) {
        return result;
    }
    let parsed = parse_uv(args)?;
    let home = config::Config::home()?;
    let (_, config) = config::Config::load()?;
    let index = approved_index(&config, parsed.index_url.as_deref())?;
    let requirements = parsed.requirements.clone().unwrap_or_default();
    let (pins, inputs, requirements_path) = load_pins(&requirements, &index, "uv", &home)?;

    let uv = guard::executable("uv", &home)?;
    let uv_version = check_uv_version(&uv, &home)?;

    // The target interpreter is a fact: --python, the active venv, or
    // python3 for --target/--system. uv's own discovery/creation of
    // environments is never used, because the target must be probed
    // before assessment.
    let python = match &parsed.python {
        Some(spec) => resolve_python(spec, &home)?,
        None if parsed.target.is_some() || parsed.system => guard::executable("python3", &home)?,
        None => match std::env::var_os("VIRTUAL_ENV") {
            Some(venv) => {
                let candidate = PathBuf::from(&venv).join("bin").join("python");
                ensure_usage!(
                    candidate.is_file(),
                    "VIRTUAL_ENV {} has no bin/python interpreter",
                    PathBuf::from(&venv).display()
                );
                candidate
            }
            None => {
                return Err(usage(
                    "guarded uv requires --python, --target, --system or an active VIRTUAL_ENV; \
                     uv environment discovery/creation is refused",
                ));
            }
        },
    };
    let target: TargetEnvironment = probe_python(&python)?;

    let mut prepared = match prepare(
        cli,
        GuardSpec {
            adapter: "uv",
            index,
            pins,
            root_extras: parsed.root_extras.clone(),
            selected_extras: vec![],
            inputs: Some(inputs),
            allow_prereleases: parsed.allow_prereleases,
            target,
            input_paths: vec![requirements_path.clone()],
            primary_input: requirements_path,
            limitations: vec![
                "Only the exact hash-pinned wheel set was assessed; uv resolution was confined to the private wheelhouse",
                "Publish age uses the index upload-time bound to the pinned digest; indexes without PEP 691 upload-time evidence block",
                "No package code executed during assessment; installed code runs later with normal user permissions",
                "uv sync/add/tool and direct unwrapped uv invocations are outside this guard",
            ],
        },
    )? {
        PrepareOutcome::Ready(prepared) => prepared,
        PrepareOutcome::Blocked(code) => return Ok(code),
    };
    match authorize(
        cli,
        &mut prepared,
        json!({
            "uv_version": uv_version,
            "python": python.display().to_string(),
            "target": parsed.target.as_ref().map(|path| path.display().to_string()),
            "system": parsed.system,
        }),
    )? {
        AuthorizeOutcome::Approved => {}
        AuthorizeOutcome::Blocked(code) => return Ok(code),
    }
    eprintln!(
        "zoli: approved {} distributions; uv installs offline from a private wheelhouse",
        prepared.package_count
    );
    let mut command = Command::new(&uv);
    sanitise(&mut command, &["uv_", "pip_"], PYTHON_KEYS);
    command
        .env("PATH", child_path(&home))
        .env("UV_NO_CACHE", "1")
        .env("UV_OFFLINE", "1")
        .env("UV_NO_CONFIG", "1")
        .env("UV_PYTHON_DOWNLOADS", "never")
        .env("UV_CACHE_DIR", prepared.private.path().join("uv-cache"))
        .args(["pip", "install"])
        .args([
            "--offline",
            "--no-cache",
            "--no-config",
            "--no-index",
            "--require-hashes",
            "--no-deps",
            "--only-binary",
            ":all:",
            "--no-progress",
        ])
        .arg("--find-links")
        .arg(&prepared.wheelhouse)
        .arg("--python")
        .arg(&python);
    if parsed.system {
        command.arg("--system");
        if parsed.break_system_packages {
            command.arg("--break-system-packages");
        }
    }
    if let Some(target_dir) = &parsed.target {
        command.arg("--target").arg(target_dir);
    }
    let status = command
        .args(&parsed.verbosity)
        .arg("-r")
        .arg(&prepared.approved_requirements)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()?;
    let exit_code = guard::code(status);
    audit_exit(&prepared.home, "uv", exit_code)?;
    Ok(exit_code)
}

// -------------------------------------------------------------- pipx

#[derive(Default)]
struct PipxArgs {
    spec_name: String,
    spec_version: String,
    spec_extras: Vec<String>,
    requirements: Option<PathBuf>,
    python: Option<String>,
    index_url: Option<String>,
    root_extras: Vec<(String, String)>,
    allow_prereleases: bool,
    force: bool,
    suffix: Option<String>,
    include_deps: bool,
    apps: Vec<String>,
    verbosity: Vec<String>,
}

fn parse_pipx(args: &[String]) -> Result<PipxArgs> {
    if args.first().map(String::as_str) != Some("install") {
        return Err(usage(
            "guarded pipx supports `pipx install name==version -r requirements.txt` only; \
             other pipx commands are refused",
        ));
    }
    let mut parsed = PipxArgs::default();
    let mut spec: Option<String> = None;
    let mut reader = ArgReader::new(&args[1..]);
    while let Some((flag, inline)) = reader.next() {
        match flag {
            "-r" | "--requirements" => {
                ensure_usage!(
                    parsed.requirements.is_none(),
                    "guarded pipx accepts exactly one requirements file"
                );
                parsed.requirements = Some(PathBuf::from(reader.value(flag, inline)?));
            }
            "--python" => {
                ensure_usage!(parsed.python.is_none(), "--python given twice");
                parsed.python = Some(reader.value(flag, inline)?);
            }
            "-i" | "--index-url" => {
                ensure_usage!(parsed.index_url.is_none(), "--index-url given twice");
                parsed.index_url = Some(reader.value(flag, inline)?);
            }
            "--root-extra" => parsed
                .root_extras
                .push(root_extra(&reader.value(flag, inline)?)?),
            "--pre" => {
                reader.no_value(flag, &inline)?;
                parsed.allow_prereleases = true;
            }
            "--force" | "-f" => {
                reader.no_value(flag, &inline)?;
                parsed.force = true;
            }
            "--suffix" => {
                ensure_usage!(parsed.suffix.is_none(), "--suffix given twice");
                parsed.suffix = Some(reader.value(flag, inline)?);
            }
            "--include-deps" => {
                reader.no_value(flag, &inline)?;
                parsed.include_deps = true;
            }
            "--app" => parsed.apps.push(reader.value(flag, inline)?),
            "--backend" => {
                let value = reader.value(flag, inline)?;
                ensure_usage!(
                    value == "uv",
                    "guarded pipx uses the uv backend only; the pip backend's shared-pip \
                     maintenance can download unapproved code"
                );
            }
            "--fetch-python" => {
                let value = reader.value(flag, inline)?;
                ensure_usage!(
                    value == "never",
                    "guarded pipx never downloads a Python interpreter"
                );
            }
            "--skip-maintenance" => reader.no_value(flag, &inline)?,
            "-q" | "--quiet" | "-v" | "--verbose" => parsed.verbosity.push(flag.to_owned()),
            _ if !flag.starts_with('-') && inline.is_none() => {
                ensure_usage!(
                    spec.is_none(),
                    "guarded pipx installs exactly one pinned package"
                );
                spec = Some(flag.to_owned());
            }
            _ => {
                return Err(usage(format!(
                    "guarded pipx refuses {flag:?}: only `pipx install name[extras]==version \
                     -r requirements.txt` with --python, --force, --suffix, --include-deps, \
                     --app, an already-approved --index-url and -q/-v is supported; unpinned, \
                     URL/VCS/local/editable specs, --pip-args, --preinstall, --global, \
                     --system-site-packages and interpreter downloads refuse"
                )));
            }
        }
    }
    let spec = spec.ok_or_else(|| usage("guarded pipx requires a pinned name==version spec"))?;
    let (name_extras, version) = spec
        .split_once("==")
        .filter(|(name, version)| !name.is_empty() && !version.is_empty())
        .ok_or_else(|| usage("guarded pipx requires an exact name==version spec"))?;
    ensure_usage!(
        !version.contains(['*', ',', ';', ' ', '@']),
        "guarded pipx requires an exact version, not a range or direct reference"
    );
    let (name, extras) = match name_extras.split_once('[') {
        Some((name, extras)) => {
            let extras = extras
                .strip_suffix(']')
                .ok_or_else(|| usage("malformed extras in pipx spec"))?;
            (
                name,
                extras
                    .split(',')
                    .filter(|extra| !extra.trim().is_empty())
                    .map(|extra| extra.trim().to_owned())
                    .collect::<Vec<_>>(),
            )
        }
        None => (name_extras, Vec::new()),
    };
    ensure_usage!(
        !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
        "guarded pipx requires a plain distribution name"
    );
    parsed.spec_name = normalize_name(name);
    parsed.spec_version = version.to_owned();
    parsed.spec_extras = extras;
    ensure_usage!(
        parsed.requirements.is_some(),
        "guarded pipx requires -r requirements.txt with the complete hash-pinned set"
    );
    Ok(parsed)
}

fn shell_quote(path: &Path) -> String {
    format!("'{}'", path.display().to_string().replace('\'', "'\\''"))
}

/// Dispatch a guarded pipx invocation.
pub fn run_pipx(cli: &Cli, args: &[String]) -> Result<u8> {
    if let Some(result) = nested("pipx", args) {
        return result;
    }
    let parsed = parse_pipx(args)?;
    let home = config::Config::home()?;
    let (_, config) = config::Config::load()?;
    let index = approved_index(&config, parsed.index_url.as_deref())?;
    let requirements = parsed.requirements.clone().unwrap_or_default();
    let (pins, inputs, requirements_path) = load_pins(&requirements, &index, "pipx", &home)?;
    ensure_usage!(
        pins.iter().any(|pin| {
            pin.name == parsed.spec_name
                && zoli_intel::pep440::equivalent(&pin.version, &parsed.spec_version)
                    .unwrap_or(false)
        }),
        "pipx spec {}=={} is not in the hash-pinned requirements set",
        parsed.spec_name,
        parsed.spec_version
    );

    let pipx = guard::executable("pipx", &home)?;
    let pipx_version = tool_version(&pipx, &home)?;
    let (major, minor, _) = version_triple(&pipx_version)
        .with_context(|| format!("unexpected pipx --version output: {pipx_version:?}"))?;
    ensure_usage!(
        major == 1 && minor >= 7,
        "this install guard is validated for pipx 1.7-1.x (locally 1.21.5); pipx {pipx_version} refuses execution"
    );
    // The uv backend is required; pipx finds uv on PATH or bundled.
    let uv = guard::executable("uv", &home).map_err(|_| {
        usage("guarded pipx requires uv on PATH for its uv backend; the pip backend is refused")
    })?;
    let uv_version = check_uv_version(&uv, &home)?;

    let python = match &parsed.python {
        Some(spec) => resolve_python(spec, &home)?,
        None => python_for(&pipx, &home)?,
    };
    let target = probe_python(&python)?;

    let mut root_extras = parsed.root_extras.clone();
    for extra in &parsed.spec_extras {
        root_extras.push((parsed.spec_name.clone(), extra.clone()));
    }
    let mut prepared = match prepare(
        cli,
        GuardSpec {
            adapter: "pipx",
            index,
            pins,
            root_extras,
            selected_extras: vec![],
            inputs: Some(inputs),
            allow_prereleases: parsed.allow_prereleases,
            target,
            input_paths: vec![requirements_path.clone()],
            primary_input: requirements_path,
            limitations: vec![
                "Only the exact hash-pinned wheel set was assessed; pipx/uv resolution was confined to the private wheelhouse",
                "Publish age uses the index upload-time bound to the pinned digest; indexes without PEP 691 upload-time evidence block",
                "No package code executed during assessment; the installed application's entry points run later with normal user permissions",
                "pipx uses its uv backend only; other pipx commands and direct unwrapped pipx invocations are outside this guard",
            ],
        },
    )? {
        PrepareOutcome::Ready(prepared) => prepared,
        PrepareOutcome::Blocked(code) => return Ok(code),
    };
    match authorize(
        cli,
        &mut prepared,
        json!({
            "pipx_version": pipx_version,
            "uv_version": uv_version,
            "python": python.display().to_string(),
            "spec": format!("{}=={}", parsed.spec_name, parsed.spec_version),
        }),
    )? {
        AuthorizeOutcome::Approved => {}
        AuthorizeOutcome::Blocked(code) => return Ok(code),
    }
    let wheel = prepared
        .wheelhouse
        .join(&prepared.filenames[&parsed.spec_name]);
    eprintln!(
        "zoli: approved {} distributions; pipx installs offline from a private wheelhouse",
        prepared.package_count
    );
    // Preserve only pipx destination directories; every other PIPX_*,
    // UV_* and PIP_* setting is removed so configuration, caches and
    // backend selection cannot redirect the install.
    let mut command = Command::new(&pipx);
    for (key, _) in std::env::vars_os() {
        let lower = key.to_string_lossy().to_ascii_lowercase();
        let preserve = matches!(
            lower.as_str(),
            "pipx_home" | "pipx_bin_dir" | "pipx_man_dir" | "pipx_completion_dir"
        );
        if !preserve
            && (lower.starts_with("pipx_")
                || lower.starts_with("uv_")
                || lower.starts_with("pip_")
                || PYTHON_KEYS.contains(&lower.as_str()))
        {
            command.env_remove(key);
        }
    }
    let pip_args = format!(
        "--offline --no-cache --no-config --no-index --find-links {} --only-binary :all:",
        shell_quote(&prepared.wheelhouse)
    );
    command
        .env("PATH", child_path(&home))
        .env("PYTHONNOUSERSITE", "1")
        .env("ZOLI_WRAPPED", "1")
        .env("UV_NO_CACHE", "1")
        .env("UV_OFFLINE", "1")
        .env("UV_NO_CONFIG", "1")
        .env("UV_PYTHON_DOWNLOADS", "never")
        .env("UV_CACHE_DIR", prepared.private.path().join("uv-cache"))
        .env("PIPX_DEFAULT_BACKEND", "uv")
        .env("PIPX_FETCH_PYTHON", "never")
        .arg("install")
        .arg(&wheel)
        .args(["--backend", "uv", "--fetch-python", "never"])
        .arg("--python")
        .arg(&python)
        .arg("--pip-args")
        .arg(pip_args);
    if parsed.force {
        command.arg("--force");
    }
    if let Some(suffix) = &parsed.suffix {
        command.arg("--suffix").arg(suffix);
    }
    if parsed.include_deps {
        command.arg("--include-deps");
    }
    for app in &parsed.apps {
        command.arg("--app").arg(app);
    }
    let status = command
        .args(&parsed.verbosity)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()?;
    let exit_code = guard::code(status);
    audit_exit(&prepared.home, "pipx", exit_code)?;
    Ok(exit_code)
}

// ------------------------------------------------------------ poetry

#[derive(Default)]
struct PoetryArgs {
    no_root: bool,
    only: Vec<String>,
    with: Vec<String>,
    without: Vec<String>,
    all_groups: bool,
    extras: Vec<String>,
    all_extras: bool,
    sync: bool,
    index_url: Option<String>,
    venv: Option<PathBuf>,
    project: Option<PathBuf>,
    verbosity: Vec<String>,
}

fn split_list(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

fn parse_poetry(args: &[String]) -> Result<PoetryArgs> {
    if args.first().map(String::as_str) != Some("install") {
        return Err(usage(
            "guarded poetry supports `poetry install --no-root` only; \
             other poetry commands are refused",
        ));
    }
    let mut parsed = PoetryArgs::default();
    let mut reader = ArgReader::new(&args[1..]);
    while let Some((flag, inline)) = reader.next() {
        match flag {
            "--no-root" => {
                reader.no_value(flag, &inline)?;
                parsed.no_root = true;
            }
            "--only" => parsed.only.extend(split_list(&reader.value(flag, inline)?)),
            "--with" => parsed.with.extend(split_list(&reader.value(flag, inline)?)),
            "--without" => parsed
                .without
                .extend(split_list(&reader.value(flag, inline)?)),
            "--all-groups" => {
                reader.no_value(flag, &inline)?;
                parsed.all_groups = true;
            }
            "-E" | "--extras" => parsed
                .extras
                .extend(split_list(&reader.value(flag, inline)?)),
            "--all-extras" => {
                reader.no_value(flag, &inline)?;
                parsed.all_extras = true;
            }
            "--sync" => {
                reader.no_value(flag, &inline)?;
                parsed.sync = true;
            }
            "--index-url" => {
                ensure_usage!(parsed.index_url.is_none(), "--index-url given twice");
                parsed.index_url = Some(reader.value(flag, inline)?);
            }
            "--venv" => {
                ensure_usage!(parsed.venv.is_none(), "--venv given twice");
                parsed.venv = Some(PathBuf::from(reader.value(flag, inline)?));
            }
            "-P" | "--project" | "-C" | "--directory" => {
                ensure_usage!(parsed.project.is_none(), "--project given twice");
                parsed.project = Some(PathBuf::from(reader.value(flag, inline)?));
            }
            // Redundant with the invocation Zoli constructs.
            "--no-cache" | "--no-plugins" | "--no-interaction" | "-n" | "--no-ansi" => {
                reader.no_value(flag, &inline)?;
            }
            "-q" | "--quiet" | "-v" | "--verbose" => parsed.verbosity.push(flag.to_owned()),
            _ => {
                return Err(usage(format!(
                    "guarded poetry refuses {flag:?}: only `poetry install --no-root` with \
                     --only/--with/--without/--all-groups, -E/--all-extras, --sync, \
                     --project, --venv, an already-approved --index-url and -q/-v is \
                     supported; root-package builds, --dry-run, --compile and other \
                     poetry commands refuse"
                )));
            }
        }
    }
    ensure_usage!(
        parsed.no_root,
        "guarded poetry requires --no-root; building/installing the root package is refused"
    );
    Ok(parsed)
}

/// Canonical index base for comparing Poetry source URLs, which name
/// the simple API (`https://pypi.org/simple`) rather than the base.
fn source_base(url: &str) -> Option<String> {
    let trimmed = url.trim_end_matches('/');
    let base = trimmed.strip_suffix("/simple").unwrap_or(trimmed);
    canonical_index_url(base).ok()
}

/// Private loopback simple index serving only approved wheel bytes.
struct LocalIndex {
    port: u16,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl LocalIndex {
    fn start(
        wheelhouse: &Path,
        filenames: &BTreeMap<String, String>,
        digests: &BTreeMap<String, String>,
    ) -> Result<Self> {
        let mut wheels: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut pages: BTreeMap<String, String> = BTreeMap::new();
        for (name, filename) in filenames {
            wheels.insert(filename.clone(), std::fs::read(wheelhouse.join(filename))?);
            pages.insert(
                name.clone(),
                format!(
                    "<!DOCTYPE html><html><body><a href=\"../../packages/{filename}#sha256={}\">{filename}</a></body></html>",
                    digests[name]
                ),
            );
        }
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let port = listener.local_addr()?.port();
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = stop.clone();
        let thread = std::thread::spawn(move || {
            while !thread_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                        let mut request = [0u8; 8192];
                        let read = stream.read(&mut request).unwrap_or(0);
                        let text = String::from_utf8_lossy(&request[..read]);
                        let path = text.split_whitespace().nth(1).unwrap_or_default();
                        let (status, content_type, body): (&str, &str, Vec<u8>) =
                            if let Some(name) = path
                                .strip_prefix("/simple/")
                                .and_then(|rest| rest.strip_suffix('/'))
                            {
                                match pages.get(&normalize_name(name)) {
                                    Some(page) => {
                                        ("200 OK", "text/html", page.clone().into_bytes())
                                    }
                                    None => ("404 Not Found", "text/plain", vec![]),
                                }
                            } else if let Some(filename) = path.strip_prefix("/packages/") {
                                match wheels.get(filename) {
                                    Some(bytes) => {
                                        ("200 OK", "application/octet-stream", bytes.clone())
                                    }
                                    None => ("404 Not Found", "text/plain", vec![]),
                                }
                            } else {
                                ("404 Not Found", "text/plain", vec![])
                            };
                        let header = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(header.as_bytes());
                        let _ = stream.write_all(&body);
                        let _ = stream.flush();
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            port,
            stop,
            thread: Some(thread),
        })
    }
    fn url(&self) -> String {
        format!("http://127.0.0.1:{}/simple", self.port)
    }
}

impl Drop for LocalIndex {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Dispatch a guarded Poetry invocation.
pub fn run_poetry(cli: &Cli, args: &[String]) -> Result<u8> {
    if let Some(result) = nested("poetry", args) {
        return result;
    }
    let parsed = parse_poetry(args)?;
    let home = config::Config::home()?;
    let (_, config) = config::Config::load()?;
    let index = approved_index(&config, parsed.index_url.as_deref())?;

    let project_dir = parsed
        .project
        .clone()
        .unwrap_or_else(|| PathBuf::from("."))
        .canonicalize()
        .context("cannot read the Poetry project directory")?;
    let pyproject_path = project_dir.join("pyproject.toml");
    let lock_path = project_dir.join("poetry.lock");
    ensure_usage!(
        lock_path.is_file(),
        "guarded poetry requires an existing poetry.lock; run `poetry lock` first"
    );
    let inputs = Inputs::capture(&[
        pyproject_path.clone(),
        lock_path.clone(),
        home.join("config.json"),
    ])?;
    let pyproject_text = String::from_utf8(inputs.bytes(&pyproject_path)?)
        .context("pyproject.toml must be UTF-8")?;
    let lock_text =
        String::from_utf8(inputs.bytes(&lock_path)?).context("poetry.lock must be UTF-8")?;
    let project = PoetryProject::parse(&pyproject_text, &lock_text)?;

    // Every declared source must already be approved; a source in
    // pyproject can never authorize a new origin.
    for (name, url) in &project.sources {
        let base = source_base(url);
        let approved = {
            let mut urls = vec![canonical_index_url("https://pypi.org")?];
            for entry in config.registries.pypi_entries()? {
                urls.push(canonical_index_url(&entry.url)?);
            }
            urls
        };
        ensure_usage!(
            base.as_ref().is_some_and(|base| approved.contains(base)),
            "poetry source {name:?} ({url}) is not approved in Zoli configuration; refusing"
        );
    }

    // Group selection mirrors Poetry: --only replaces the default
    // set, --all-groups selects everything, --with/--without adjust.
    let mut groups: BTreeSet<String> = if parsed.all_groups {
        project.group_optional.keys().cloned().collect()
    } else if !parsed.only.is_empty() {
        parsed.only.iter().cloned().collect()
    } else {
        project.default_groups()
    };
    for group in &parsed.with {
        groups.insert(group.clone());
    }
    for group in &parsed.without {
        groups.remove(group);
    }
    ensure_usage!(!groups.is_empty(), "poetry group selection is empty");
    for group in &groups {
        ensure_usage!(
            project.group_optional.contains_key(group),
            "poetry group {group:?} is not declared in pyproject.toml or poetry.lock"
        );
    }
    let extras: BTreeSet<String> = if parsed.all_extras {
        project.extras.keys().cloned().collect()
    } else {
        parsed
            .extras
            .iter()
            .map(|extra| normalize_extra(extra))
            .collect()
    };
    for extra in &extras {
        ensure_usage!(
            project.extras.contains_key(extra),
            "poetry extra {extra:?} is not declared in pyproject.toml"
        );
    }

    let venv = match &parsed.venv {
        Some(path) => path
            .canonicalize()
            .with_context(|| format!("cannot read --venv {}", path.display()))?,
        None => match std::env::var_os("VIRTUAL_ENV") {
            Some(venv) => PathBuf::from(venv),
            None => {
                return Err(usage(
                    "guarded poetry requires an active VIRTUAL_ENV or --venv PATH; \
                     Poetry environment creation/discovery is refused",
                ));
            }
        },
    };
    let python = venv.join("bin").join("python");
    ensure_usage!(
        python.is_file(),
        "Poetry target venv {} has no bin/python interpreter",
        venv.display()
    );
    let target = probe_python(&python)?;

    let selected = project.selected(&groups, &extras, &target)?;
    let mut pins = Vec::new();
    for package in &selected {
        if let Some(source) = &package.source {
            ensure_usage!(
                source.kind == "legacy",
                "poetry package {} has a {} source; only index (legacy/PyPI) sources are guarded",
                package.name,
                source.kind
            );
            let base = source.url.as_deref().and_then(source_base);
            ensure_usage!(
                base.as_deref() == Some(index.as_str()),
                "poetry package {} was locked from a source that is not the approved index {}; \
                 select it with --index-url or refuse",
                package.name,
                index
            );
        } else {
            ensure_usage!(
                index == canonical_index_url("https://pypi.org")?,
                "poetry package {} was locked from PyPI but the approved index is {index}",
                package.name
            );
        }
        pins.push(Pin {
            name: normalize_name(&package.name),
            version: package.version.clone(),
            sha256: package
                .files
                .iter()
                .map(|(_, digest)| digest.clone())
                .collect(),
            exact_files: Some(package.files.clone()),
        });
    }

    let poetry = guard::executable("poetry", &home)?;
    let poetry_version = tool_version(&poetry, &home)?;
    let (major, _, _) = version_triple(&poetry_version)
        .with_context(|| format!("unexpected poetry --version output: {poetry_version:?}"))?;
    ensure_usage!(
        major == 2,
        "this install guard is validated for Poetry 2.x (locally 2.5.3); {poetry_version} refuses execution"
    );

    let mut prepared = match prepare(
        cli,
        GuardSpec {
            adapter: "poetry",
            index: index.clone(),
            pins,
            root_extras: vec![],
            selected_extras: extras.iter().cloned().collect(),
            inputs: Some(inputs),
            allow_prereleases: true,
            target,
            input_paths: vec![pyproject_path, lock_path.clone()],
            primary_input: lock_path,
            limitations: vec![
                "Only the locked wheel set for the selected groups/extras was assessed; Poetry ran in a private staging copy whose only source was a loopback index serving the approved wheelhouse",
                "Publish age uses the index upload-time bound to the pinned digest; indexes without PEP 691 upload-time evidence block",
                "No package or build-backend code executed during assessment; the root package was not installed (--no-root) and installed code runs later with normal user permissions",
                "Other poetry commands and direct unwrapped poetry invocations are outside this guard",
            ],
        },
    )? {
        PrepareOutcome::Ready(prepared) => prepared,
        PrepareOutcome::Blocked(code) => return Ok(code),
    };
    match authorize(
        cli,
        &mut prepared,
        json!({
            "poetry_version": poetry_version,
            "venv": venv.display().to_string(),
            "groups": groups.iter().collect::<Vec<_>>(),
            "extras": extras.iter().collect::<Vec<_>>(),
            "lock_version": project.lock_version,
        }),
    )? {
        AuthorizeOutcome::Approved => {}
        AuthorizeOutcome::Blocked(code) => return Ok(code),
    }

    // Stage the project privately: identical dependencies/extras/
    // groups, but the only source is the loopback approved index and
    // the lock content-hash is recomputed for the staged pyproject.
    let local_index =
        LocalIndex::start(&prepared.wheelhouse, &prepared.filenames, &prepared.digests)?;
    let (staged_pyproject, staged_lock) = project.stage(&local_index.url())?;
    let staging = prepared.private.path().join("staging");
    std::fs::create_dir(&staging)?;
    std::fs::write(staging.join("pyproject.toml"), staged_pyproject)?;
    std::fs::write(staging.join("poetry.lock"), staged_lock)?;

    eprintln!(
        "zoli: approved {} distributions; poetry installs from a private approved index",
        prepared.package_count
    );
    let mut command = Command::new(&poetry);
    sanitise(&mut command, &["poetry_", "pip_", "uv_"], PYTHON_KEYS);
    command
        .current_dir(&staging)
        .env("PATH", child_path(&home))
        .env("VIRTUAL_ENV", &venv)
        .env(
            "POETRY_CACHE_DIR",
            prepared.private.path().join("poetry-cache"),
        )
        .env(
            "POETRY_CONFIG_DIR",
            prepared.private.path().join("poetry-config"),
        )
        .env(
            "POETRY_DATA_DIR",
            prepared.private.path().join("poetry-data"),
        )
        .env("POETRY_VIRTUALENVS_CREATE", "false")
        .env("POETRY_KEYRING_ENABLED", "false")
        .env("POETRY_INSTALLER_ONLY_BINARY", ":all:")
        .env("POETRY_INSTALLER_PARALLEL", "false")
        .args([
            "install",
            "--no-root",
            "--no-cache",
            "--no-plugins",
            "--no-interaction",
        ]);
    // Passing --only for the default group set makes Poetry treat
    // optional (extra-only) packages as selected; omit it when the
    // selection is exactly Poetry's default.
    if groups != project.default_groups() {
        for group in &groups {
            command.arg("--only").arg(group);
        }
    }
    for extra in &extras {
        command.arg("-E").arg(extra);
    }
    if parsed.sync {
        command.arg("--sync");
    }
    let status = command
        .args(&parsed.verbosity)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()?;
    drop(local_index);
    let exit_code = guard::code(status);
    audit_exit(&prepared.home, "poetry", exit_code)?;
    Ok(exit_code)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn owned(args: &[&str]) -> Vec<String> {
        args.iter().map(|arg| arg.to_string()).collect()
    }

    #[test]
    fn uv_surface_refuses_everything_unguarded() {
        assert!(
            parse_uv(&owned(&[
                "pip", "install", "-r", "r.txt", "--target", "vendor"
            ]))
            .is_ok()
        );
        for args in [
            vec!["sync"],
            vec!["pip", "install", "fixture==1.0"],
            vec![
                "pip",
                "install",
                "-r",
                "r.txt",
                "--extra-index-url",
                "https://x.invalid",
            ],
            vec!["pip", "install", "-r", "r.txt", "--find-links", "."],
            vec!["pip", "install", "-r", "r.txt", "--python-version", "3.9"],
            vec!["tool", "install", "fixture"],
        ] {
            assert!(parse_uv(&owned(&args)).is_err(), "{args:?}");
        }
    }

    #[test]
    fn pipx_surface_refuses_everything_unguarded() {
        let parsed = parse_pipx(&owned(&["install", "fixture[cli]==1.0", "-r", "r.txt"])).unwrap();
        assert_eq!(parsed.spec_name, "fixture");
        assert_eq!(parsed.spec_extras, ["cli"]);
        for args in [
            vec!["install", "fixture", "-r", "r.txt"],
            vec!["install", "fixture>=1", "-r", "r.txt"],
            vec!["install", "https://x.invalid/fixture.whl", "-r", "r.txt"],
            vec!["install", "fixture==1.0"],
            vec![
                "install",
                "fixture==1.0",
                "-r",
                "r.txt",
                "--pip-args=--index-url=https://x.invalid",
            ],
            vec!["install", "fixture==1.0", "-r", "r.txt", "--backend", "pip"],
            vec!["run", "fixture"],
        ] {
            assert!(parse_pipx(&owned(&args)).is_err(), "{args:?}");
        }
    }

    #[test]
    fn poetry_surface_refuses_everything_unguarded() {
        assert!(parse_poetry(&owned(&["install", "--no-root", "--only", "main"])).is_ok());
        for args in [
            vec!["install"],
            vec!["install", "--no-root", "--dry-run"],
            vec!["add", "fixture"],
            vec!["install", "--no-root", "--compile"],
        ] {
            assert!(parse_poetry(&owned(&args)).is_err(), "{args:?}");
        }
    }
}
