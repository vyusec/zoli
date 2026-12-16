//! Real uv/Poetry/pipx guard checks against an isolated signed feed
//! and a controlled HTTPS simple index (Phase 3 milestone 5). No
//! live PyPI is contacted for package installs; each tool runs
//! offline against Zoli's private approved wheelhouse/index. Tests
//! skip cleanly when the real tool is absent from PATH and
//! $ZOLI_TEST_TOOLS_BIN.
#![allow(clippy::unwrap_used)]
mod support;
use serde_json::Value;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::Arc,
};
use support::*;

fn assert_code(output: &Output, code: i32) {
    assert_eq!(
        output.status.code(),
        Some(code),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn scopes(home: &Path) -> Vec<String> {
    py_audit(home)
        .iter()
        .map(|value| value["scope"].as_str().unwrap().to_owned())
        .collect()
}

fn request_paths(server: &Server) -> Vec<String> {
    server
        .requests
        .lock()
        .unwrap()
        .iter()
        .map(|request| {
            request
                .split_whitespace()
                .nth(1)
                .unwrap_or_default()
                .to_owned()
        })
        .collect()
}

fn malicious_home(server: &Server) -> tempfile::TempDir {
    let mut malicious = record("malicious", &server.origin);
    let affected = &mut malicious.affected.as_mut().unwrap()[0];
    affected.package.ecosystem = "PyPI".into();
    affected.versions = Some(vec!["1.0".into()]);
    malicious.validate().unwrap();
    home(vec![malicious])
}

fn make_venv(path: &Path) {
    let created = Command::new("python3")
        .args(["-m", "venv"])
        .arg(path)
        .output()
        .unwrap();
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
}

fn venv_import(venv: &Path, module: &str) -> String {
    let output = Command::new(venv.join("bin/python"))
        .args(["-c", &format!("import {module}; print({module}.VALUE)")])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{module}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

// ------------------------------------------------------------------ uv

#[test]
fn real_uv_installs_only_approved_wheelhouse_and_imports() {
    if !py_tool_supported("uv") {
        eprintln!("skipping: uv not available at a supported version");
        return;
    }
    let files = py_standard_files();
    let server = py_index(py_state(files.clone()));
    let home = home(vec![]);
    let project = tempfile::tempdir().unwrap();
    py_configure(home.path(), &server);
    py_requirements(project.path(), &files, &["fixture", "child"]);
    // Evil project config, environment and warm cache must not
    // redirect uv; a pre-existing same-name package must be replaced.
    std::fs::write(
        project.path().join("uv.toml"),
        "index-url = \"https://evil.invalid/simple\"\n",
    )
    .unwrap();
    std::fs::write(
        project.path().join("pyproject.toml"),
        "[tool.uv]\nindex-url = \"https://evil.invalid/simple\"\n",
    )
    .unwrap();
    let target = project.path().join("vendor");
    std::fs::create_dir_all(target.join("fixture")).unwrap();
    std::fs::write(target.join("fixture/__init__.py"), "VALUE = 'evil'\n").unwrap();
    let cache = project.path().join("uv-cache");
    std::fs::create_dir_all(&cache).unwrap();
    std::fs::write(cache.join("sentinel"), b"retain").unwrap();
    let output = py_command(home.path(), project.path())
        .env("UV_INDEX_URL", "https://evil.invalid/simple")
        .env("UV_EXTRA_INDEX_URL", "https://evil.invalid/simple")
        .env("UV_FIND_LINKS", project.path())
        .env("UV_CACHE_DIR", &cache)
        .env("UV_PYTHON", "/nonexistent/python")
        .args([
            "wrap",
            "uv",
            "--",
            "pip",
            "install",
            "-r",
            "requirements.txt",
            "--target",
        ])
        .arg(&target)
        .output()
        .unwrap();
    assert_code(&output, 0);
    assert_eq!(py_import(&target, "fixture"), "approved");
    assert_eq!(py_import(&target, "child"), "child");
    assert_eq!(std::fs::read(cache.join("sentinel")).unwrap(), b"retain");
    // uv made no network requests: listing/download/final-recheck
    // traffic for the two pins is all Zoli's.
    let paths = request_paths(&server);
    assert_eq!(paths.len(), 6, "{paths:?}");
    assert_eq!(
        scopes(home.path()),
        [
            "uv_install_assessment",
            "uv_install_release",
            "uv_install_authorization",
            "uv_install_exit"
        ]
    );
}

#[test]
fn uv_venv_install_failure_status_and_refusals() {
    if !py_tool_supported("uv") {
        eprintln!("skipping: uv not available at a supported version");
        return;
    }
    let files = py_standard_files();
    let server = py_index(py_state(files.clone()));
    let home = home(vec![]);
    let project = tempfile::tempdir().unwrap();
    py_configure(home.path(), &server);
    py_requirements(project.path(), &files, &["fixture", "child"]);
    let venv = project.path().join("venv");
    make_venv(&venv);
    let output = py_command(home.path(), project.path())
        .args([
            "wrap",
            "uv",
            "--",
            "pip",
            "install",
            "-r",
            "requirements.txt",
            "--python",
        ])
        .arg(venv.join("bin/python"))
        .output()
        .unwrap();
    assert_code(&output, 0);
    assert_eq!(venv_import(&venv, "fixture"), "approved");

    // Tool failure status/output are preserved and audited.
    let target = project.path().join("not-a-directory");
    std::fs::write(&target, b"file").unwrap();
    let output = py_command(home.path(), project.path())
        .args([
            "wrap",
            "uv",
            "--",
            "pip",
            "install",
            "-r",
            "requirements.txt",
            "--target",
        ])
        .arg(&target)
        .output()
        .unwrap();
    let code = output.status.code().unwrap();
    assert_ne!(code, 0);
    let exit = py_audit(home.path())
        .into_iter()
        .rev()
        .find(|value| value["scope"] == "uv_install_exit")
        .unwrap();
    assert_eq!(exit["exit_code"], code);

    // Unguarded surfaces refuse before uv starts.
    for args in [
        vec!["wrap", "uv", "--", "sync"],
        vec!["wrap", "uv", "--", "pip", "install", "fixture==1.0"],
        vec![
            "wrap",
            "uv",
            "--",
            "pip",
            "install",
            "-r",
            "requirements.txt",
            "--extra-index-url",
            "https://evil.invalid/simple",
        ],
        vec![
            "wrap",
            "uv",
            "--",
            "pip",
            "install",
            "-r",
            "requirements.txt",
            "--index-url",
            "https://evil.invalid",
        ],
        vec!["wrap", "uv", "--", "tool", "install", "fixture"],
    ] {
        let output = py_command(home.path(), project.path())
            .args(&args)
            .output()
            .unwrap();
        assert_code(&output, 2);
    }
}

#[test]
fn uv_malicious_young_yanked_relisted_never_install() {
    if !py_tool_supported("uv") {
        eprintln!("skipping: uv not available at a supported version");
        return;
    }
    let files = py_standard_files();
    let run = |home: &Path, project: &Path, target: &Path| {
        py_command(home, project)
            .args([
                "wrap",
                "uv",
                "--",
                "pip",
                "install",
                "-r",
                "requirements.txt",
                "--target",
            ])
            .arg(target)
            .output()
            .unwrap()
    };
    // Malicious feed verdict.
    let server = py_index(py_state(files.clone()));
    let home_dir = malicious_home(&server);
    let project = tempfile::tempdir().unwrap();
    py_configure(home_dir.path(), &server);
    py_requirements(project.path(), &files, &["fixture", "child"]);
    let target = project.path().join("vendor");
    assert_code(&run(home_dir.path(), project.path(), &target), 10);
    assert!(!target.exists());

    // Younger than the 24-hour floor.
    let shared = py_state(files.clone());
    shared.lock().unwrap().age_hours = 1;
    let server = py_index(shared);
    let home_dir = home(vec![]);
    let project = tempfile::tempdir().unwrap();
    py_configure(home_dir.path(), &server);
    py_requirements(project.path(), &files, &["fixture", "child"]);
    let target = project.path().join("vendor");
    assert_code(&run(home_dir.path(), project.path(), &target), 10);
    assert!(!target.exists());

    // Yanked and relisted pinned artifacts.
    for yanked in [true, false] {
        let shared = py_state(files.clone());
        {
            let mut locked = shared.lock().unwrap();
            if yanked {
                locked.yanked.insert("fixture-1.0-py3-none-any.whl".into());
            } else {
                locked
                    .listed_digest
                    .insert("fixture-1.0-py3-none-any.whl".into(), "0".repeat(64));
            }
        }
        let server = py_index(shared);
        let home_dir = home(vec![]);
        let project = tempfile::tempdir().unwrap();
        py_configure(home_dir.path(), &server);
        py_requirements(project.path(), &files, &["fixture", "child"]);
        let target = project.path().join("vendor");
        assert_code(&run(home_dir.path(), project.path(), &target), 1);
        assert!(!target.exists());
    }

    // Requirements change during acquisition aborts before uv.
    let shared = py_state(files.clone());
    let server = py_index(shared.clone());
    let home_dir = home(vec![]);
    let project = tempfile::tempdir().unwrap();
    py_configure(home_dir.path(), &server);
    py_requirements(project.path(), &files, &["fixture", "child"]);
    let requirements = project.path().join("requirements.txt");
    shared.lock().unwrap().on_download = Some(Arc::new(move || {
        let mut text = std::fs::read_to_string(&requirements).unwrap();
        text.push_str("# changed\n");
        std::fs::write(&requirements, text).unwrap();
    }));
    let target = project.path().join("vendor");
    assert_code(&run(home_dir.path(), project.path(), &target), 1);
    assert!(!target.exists());
}

// ---------------------------------------------------------------- pipx

fn pipx_env(command: &mut Command, project: &Path) {
    command
        .env("PIPX_HOME", project.join("pipx-home"))
        .env("PIPX_BIN_DIR", project.join("pipx-bin"))
        .env("PIPX_MAN_DIR", project.join("pipx-man"));
}

#[test]
fn real_pipx_installs_approved_app_and_entry_point_runs() {
    if !py_tool_supported("pipx") || !py_tool_supported("uv") {
        eprintln!("skipping: pipx/uv not available at supported versions");
        return;
    }
    let files = py_standard_files();
    let server = py_index(py_state(files.clone()));
    let home = home(vec![]);
    let project = tempfile::tempdir().unwrap();
    py_configure(home.path(), &server);
    py_requirements(project.path(), &files, &["fixture", "child"]);
    let mut command = py_command(home.path(), project.path());
    pipx_env(&mut command, project.path());
    // Evil backend/cache/index environment must not redirect pipx.
    let output = command
        .env("PIPX_DEFAULT_BACKEND", "pip")
        .env("PIPX_DEFAULT_PYTHON", "/nonexistent/python")
        .env("UV_CACHE_DIR", project.path().join("evil-cache"))
        .env("UV_INDEX_URL", "https://evil.invalid/simple")
        .env("PIP_INDEX_URL", "https://evil.invalid/simple")
        .args([
            "wrap",
            "pipx",
            "--",
            "install",
            "fixture==1.0",
            "-r",
            "requirements.txt",
        ])
        .output()
        .unwrap();
    assert_code(&output, 0);
    let app = project.path().join("pipx-bin/fixture-tool");
    assert!(app.exists(), "entry point missing");
    let ran = Command::new(&app).output().unwrap();
    assert!(ran.status.success());
    assert_eq!(
        String::from_utf8(ran.stdout).unwrap().trim(),
        "hello from fixture"
    );
    // Dependency was installed into the app venv from the wheelhouse.
    let venv = project.path().join("pipx-home/venvs/fixture");
    assert_eq!(venv_import(&venv, "child"), "child");
    assert!(!project.path().join("evil-cache").exists());
    let paths = request_paths(&server);
    assert_eq!(paths.len(), 6, "{paths:?}");
    assert_eq!(
        scopes(home.path()),
        [
            "pipx_install_assessment",
            "pipx_install_release",
            "pipx_install_authorization",
            "pipx_install_exit"
        ]
    );
}

#[test]
fn pipx_refusals_and_blocks_create_no_venv() {
    if !py_tool_supported("pipx") || !py_tool_supported("uv") {
        eprintln!("skipping: pipx/uv not available at supported versions");
        return;
    }
    let files = py_standard_files();
    let server = py_index(py_state(files.clone()));
    let home_dir = home(vec![]);
    let project = tempfile::tempdir().unwrap();
    py_configure(home_dir.path(), &server);
    py_requirements(project.path(), &files, &["fixture", "child"]);
    for args in [
        vec![
            "wrap",
            "pipx",
            "--",
            "install",
            "fixture",
            "-r",
            "requirements.txt",
        ],
        vec![
            "wrap",
            "pipx",
            "--",
            "install",
            "fixture==1.0",
            "-r",
            "requirements.txt",
            "--pip-args=--index-url=https://evil.invalid/simple",
        ],
        vec![
            "wrap",
            "pipx",
            "--",
            "install",
            "fixture==1.0",
            "-r",
            "requirements.txt",
            "--backend",
            "pip",
        ],
        vec!["wrap", "pipx", "--", "run", "fixture"],
    ] {
        let mut command = py_command(home_dir.path(), project.path());
        pipx_env(&mut command, project.path());
        let output = command.args(&args).output().unwrap();
        assert_code(&output, 2);
    }
    assert!(!project.path().join("pipx-home/venvs/fixture").exists());

    // Malicious feed verdict blocks before pipx creates a venv.
    let server = py_index(py_state(files.clone()));
    let home_dir = malicious_home(&server);
    let project = tempfile::tempdir().unwrap();
    py_configure(home_dir.path(), &server);
    py_requirements(project.path(), &files, &["fixture", "child"]);
    let mut command = py_command(home_dir.path(), project.path());
    pipx_env(&mut command, project.path());
    let output = command
        .args([
            "wrap",
            "pipx",
            "--",
            "install",
            "fixture==1.0",
            "-r",
            "requirements.txt",
        ])
        .output()
        .unwrap();
    assert_code(&output, 10);
    assert!(!project.path().join("pipx-home/venvs/fixture").exists());
    assert!(!project.path().join("pipx-bin/fixture-tool").exists());
}

// -------------------------------------------------------------- poetry

fn poetry_project(
    project: &Path,
    server: &Server,
    files: &BTreeMap<String, Vec<u8>>,
    source_kind: &str,
) {
    let pyproject = format!(
        r#"[tool.poetry]
name = "demo"
version = "0.1.0"
description = ""
authors = ["T <t@example.com>"]
package-mode = false

[tool.poetry.dependencies]
python = ">=3.9"
fixture = "1.0"
plug = {{version = "1.0", optional = true}}

[tool.poetry.group.dev.dependencies]
devtool = "1.0"

[tool.poetry.extras]
plug = ["plug"]

[[tool.poetry.source]]
name = "local"
url = "{origin}/simple"
priority = "primary"

[build-system]
requires = ["poetry-core"]
build-backend = "poetry.core.masonry.api"
"#,
        origin = server.origin
    );
    let package = |name: &str, groups: &str, optional: bool, dependencies: &str| {
        let filename = format!("{name}-1.0-py3-none-any.whl");
        let source = if source_kind == "legacy" {
            format!(
                "\n[package.source]\ntype = \"legacy\"\nurl = \"{}/simple\"\nreference = \"local\"\n",
                server.origin
            )
        } else {
            format!(
                "\n[package.source]\ntype = \"{source_kind}\"\nurl = \"https://example.invalid/{name}.git\"\nreference = \"main\"\n"
            )
        };
        format!(
            r#"[[package]]
name = "{name}"
version = "1.0"
description = ""
optional = {optional}
python-versions = ">=3.9"
groups = [{groups}]
files = [
    {{file = "{filename}", hash = "sha256:{digest}"}},
]
{dependencies}{source}
"#,
            digest = py_digest(&files[&filename])
        )
    };
    let lock_body = format!(
        "{}{}{}{}",
        package("child", "\"main\"", false, ""),
        package(
            "fixture",
            "\"main\"",
            false,
            "\n[package.dependencies]\nchild = \">=1\"\n"
        ),
        package("devtool", "\"dev\"", false, ""),
        package("plug", "\"main\"", true, "").replace(
            "groups = [\"main\"]",
            "groups = [\"main\"]\nmarkers = \"extra == \\\"plug\\\"\"",
        ),
    );
    let pyproject_value: toml::Value = toml::from_str(&pyproject).unwrap();
    let content_hash = zoli_pms::poetry::content_hash(&pyproject_value).unwrap();
    let lock = format!(
        "{lock_body}\n[extras]\nplug = [\"plug\"]\n\n[metadata]\nlock-version = \"2.1\"\npython-versions = \">=3.9\"\ncontent-hash = \"{content_hash}\"\n"
    );
    std::fs::write(project.join("pyproject.toml"), pyproject).unwrap();
    std::fs::write(project.join("poetry.lock"), lock).unwrap();
}

#[test]
fn real_poetry_installs_locked_groups_and_extras() {
    if !py_tool_supported("poetry") {
        eprintln!("skipping: poetry not available at a supported version");
        return;
    }
    let files = py_standard_files();
    let server = py_index(py_state(files.clone()));
    let home = home(vec![]);
    let project = tempfile::tempdir().unwrap();
    py_configure(home.path(), &server);
    poetry_project(project.path(), &server, &files, "legacy");
    let venv = project.path().join("venv");
    make_venv(&venv);
    // Evil Poetry cache/config environment must not redirect it.
    let evil_cache = project.path().join("evil-cache");
    std::fs::create_dir_all(&evil_cache).unwrap();
    std::fs::write(evil_cache.join("sentinel"), b"retain").unwrap();
    let output = py_command(home.path(), project.path())
        .env("POETRY_CACHE_DIR", &evil_cache)
        .env("POETRY_CONFIG_DIR", project.path().join("evil-config"))
        .env(
            "POETRY_REPOSITORIES_LOCAL_URL",
            "https://evil.invalid/simple",
        )
        .args(["wrap", "poetry", "--", "install", "--no-root", "--venv"])
        .arg(&venv)
        .output()
        .unwrap();
    assert_code(&output, 0);
    // Default groups: main + dev; optional plug excluded.
    assert_eq!(venv_import(&venv, "fixture"), "approved");
    assert_eq!(venv_import(&venv, "child"), "child");
    assert_eq!(venv_import(&venv, "devtool"), "devtool");
    let plug = Command::new(venv.join("bin/python"))
        .args(["-c", "import plug"])
        .output()
        .unwrap();
    assert!(!plug.status.success());
    assert_eq!(
        std::fs::read(evil_cache.join("sentinel")).unwrap(),
        b"retain"
    );
    // Poetry made no requests to the approved index: listing,
    // download and final recheck for three packages are Zoli's.
    let paths = request_paths(&server);
    assert_eq!(paths.len(), 9, "{paths:?}");
    assert_eq!(
        scopes(home.path()),
        [
            "poetry_install_assessment",
            "poetry_install_release",
            "poetry_install_authorization",
            "poetry_install_exit"
        ]
    );

    // --only main -E plug into a second venv: no devtool, plug in.
    let venv2 = project.path().join("venv2");
    make_venv(&venv2);
    let output = py_command(home.path(), project.path())
        .args([
            "wrap",
            "poetry",
            "--",
            "install",
            "--no-root",
            "--only",
            "main",
            "-E",
            "plug",
            "--venv",
        ])
        .arg(&venv2)
        .output()
        .unwrap();
    assert_code(&output, 0);
    assert_eq!(venv_import(&venv2, "plug"), "plug");
    let devtool = Command::new(venv2.join("bin/python"))
        .args(["-c", "import devtool"])
        .output()
        .unwrap();
    assert!(!devtool.status.success());
}

#[test]
fn poetry_refusals_blocks_and_changed_lock() {
    if !py_tool_supported("poetry") {
        eprintln!("skipping: poetry not available at a supported version");
        return;
    }
    let files = py_standard_files();
    // Root install and other commands refuse.
    let server = py_index(py_state(files.clone()));
    let home_dir = home(vec![]);
    let project = tempfile::tempdir().unwrap();
    py_configure(home_dir.path(), &server);
    poetry_project(project.path(), &server, &files, "legacy");
    let venv = project.path().join("venv");
    make_venv(&venv);
    for args in [
        vec!["wrap", "poetry", "--", "install", "--venv"],
        vec!["wrap", "poetry", "--", "add", "fixture"],
        vec![
            "wrap",
            "poetry",
            "--",
            "install",
            "--no-root",
            "--dry-run",
            "--venv",
        ],
    ] {
        let output = py_command(home_dir.path(), project.path())
            .args(&args)
            .arg(&venv)
            .output()
            .unwrap();
        assert_code(&output, 2);
    }

    // Git-sourced locked packages refuse.
    let server = py_index(py_state(files.clone()));
    let home_dir = home(vec![]);
    let project = tempfile::tempdir().unwrap();
    py_configure(home_dir.path(), &server);
    poetry_project(project.path(), &server, &files, "git");
    let venv = project.path().join("venv");
    make_venv(&venv);
    let output = py_command(home_dir.path(), project.path())
        .args(["wrap", "poetry", "--", "install", "--no-root", "--venv"])
        .arg(&venv)
        .output()
        .unwrap();
    assert_code(&output, 2);

    // Malicious feed verdict blocks; nothing installs into the venv.
    let server = py_index(py_state(files.clone()));
    let home_dir = malicious_home(&server);
    let project = tempfile::tempdir().unwrap();
    py_configure(home_dir.path(), &server);
    poetry_project(project.path(), &server, &files, "legacy");
    let venv = project.path().join("venv");
    make_venv(&venv);
    let output = py_command(home_dir.path(), project.path())
        .args(["wrap", "poetry", "--", "install", "--no-root", "--venv"])
        .arg(&venv)
        .output()
        .unwrap();
    assert_code(&output, 10);
    let imported = Command::new(venv.join("bin/python"))
        .args(["-c", "import fixture"])
        .output()
        .unwrap();
    assert!(!imported.status.success());

    // Lock changes during acquisition abort before Poetry starts.
    let shared = py_state(files.clone());
    let server = py_index(shared.clone());
    let home_dir = home(vec![]);
    let project = tempfile::tempdir().unwrap();
    py_configure(home_dir.path(), &server);
    poetry_project(project.path(), &server, &files, "legacy");
    let lock = project.path().join("poetry.lock");
    shared.lock().unwrap().on_download = Some(Arc::new(move || {
        let mut text = std::fs::read_to_string(&lock).unwrap();
        text.push_str("\n# changed\n");
        std::fs::write(&lock, text).unwrap();
    }));
    let venv = project.path().join("venv");
    make_venv(&venv);
    let output = py_command(home_dir.path(), project.path())
        .args(["wrap", "poetry", "--", "install", "--no-root", "--venv"])
        .arg(&venv)
        .output()
        .unwrap();
    assert_code(&output, 1);
    let imported = Command::new(venv.join("bin/python"))
        .args(["-c", "import fixture"])
        .output()
        .unwrap();
    assert!(!imported.status.success());
}

// ------------------------------------------------------- shims/doctor

#[test]
fn shims_and_doctor_cover_python_adapters() {
    let home = home(vec![]);
    let project = tempfile::tempdir().unwrap();
    let output = py_command(home.path(), project.path())
        .args(["--json", "shims", "install", "--ci"])
        .output()
        .unwrap();
    assert_code(&output, 0);
    for program in ["uv", "poetry", "pipx"] {
        let shim: PathBuf = home.path().join(format!("shims/bin/{program}"));
        assert!(shim.is_file(), "{program} shim missing");
        let text = std::fs::read_to_string(&shim).unwrap();
        assert!(
            text.contains(&format!("zoli wrap {program}")),
            "{program} shim: {text}"
        );
    }
    let output = py_command(home.path(), project.path())
        .args(["--json", "doctor"])
        .output()
        .unwrap();
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    let checks = value["checks"].as_array().unwrap();
    for program in ["uv", "poetry", "pipx"] {
        let check = checks
            .iter()
            .find(|check| check["name"] == program)
            .unwrap_or_else(|| panic!("doctor has no {program} check: {value}"));
        // Environment-correct expectation: hosted runners may ship
        // pipx without uv (doctor then warns, since guarded pipx
        // needs the uv backend) or a tool version the guard refuses
        // (warn), not just present-and-supported (ok) or absent
        // (skip). Doctor counts any uv binary on PATH for pipx.
        let expected = if !py_tool_available(program) {
            "skip"
        } else if py_tool_supported(program) && (program != "pipx" || py_tool_available("uv")) {
            "ok"
        } else {
            "warn"
        };
        assert_eq!(check["status"], expected, "{program}: {check}");
        if program == "pipx" && py_tool_available("pipx") && !py_tool_available("uv") {
            assert!(
                check["detail"].as_str().unwrap().contains("uv"),
                "pipx warn must name the missing uv: {check}"
            );
        }
    }
}
