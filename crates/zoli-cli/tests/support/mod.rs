#![allow(dead_code, clippy::unwrap_used)]
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signer, SigningKey};
use rustls::{
    ServerConfig, ServerConnection, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha512};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};
use zoli_intel::{
    feed::{Envelope, Store, key_id, sha256},
    model::*,
    net::Fetch,
    wire::Mode,
};
pub const FEED: &str = "https://feed.example.invalid/feed";
pub fn archive(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for (path, bytes) in files {
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o644);
        header.set_size(bytes.len() as u64);
        header.set_cksum();
        builder.append_data(&mut header, path, *bytes).unwrap();
    }
    gzip(&builder.into_inner().unwrap())
}
pub fn package(source: &str) -> Vec<u8> {
    archive(&[("package/package.json",br#"{"name":"fixture","version":"1.0.0","main":"index.js","scripts":{"postinstall":"node index.js"}}"#),("package/index.js",source.as_bytes())])
}
fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut writer = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    writer.write_all(bytes).unwrap();
    writer.finish().unwrap()
}
pub fn integrity(bytes: &[u8]) -> String {
    format!("sha512-{}", STANDARD.encode(Sha512::digest(bytes)))
}
pub fn record(classification: &str, registry: &str) -> Record {
    let cases: Value = serde_json::from_str(include_str!(
        "../../../../testdata/conformance/record-encoding.json"
    ))
    .unwrap();
    let mut record: Record = serde_json::from_value(cases[0]["record"].clone()).unwrap();
    record.classification = classification.into();
    let affected = &mut record.affected.as_mut().unwrap()[0];
    affected.package.name = "fixture".into();
    affected.package.registry = registry.into();
    affected.versions = Some(vec!["1.0.0".into()]);
    record.validate().unwrap();
    record
}
pub fn home(records: Vec<Record>) -> tempfile::TempDir {
    let home = tempfile::tempdir().unwrap();
    publish(home.path(), records, 0, None);
    let key = SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes();
    let config = json!({"config_version":1,"feed":{"url":FEED,"public_key":STANDARD.encode(key)}});
    std::fs::write(
        home.path().join("config.json"),
        serde_json::to_vec(&config).unwrap(),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            home.path().join("config.json"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    home
}
pub fn publish(home: &Path, records: Vec<Record>, age_seconds: i64, source_error: Option<&str>) {
    publish_with_sequence(home, records, age_seconds, source_error, 1);
}
pub fn publish_with_sequence(
    home: &Path,
    records: Vec<Record>,
    age_seconds: i64,
    source_error: Option<&str>,
    sequence: i64,
) {
    publish_adjusted(home, records, age_seconds, source_error, sequence, |_| {});
}
pub fn publish_adjusted(
    home: &Path,
    records: Vec<Record>,
    age_seconds: i64,
    source_error: Option<&str>,
    sequence: i64,
    adjust: impl FnOnce(&mut Manifest),
) {
    let signing = SigningKey::from_bytes(&[7; 32]);
    let key = signing.verifying_key().to_bytes();
    let now = GoTime::now();
    let old = GoTime::parse(
        &time::OffsetDateTime::now_utc()
            .checked_sub(time::Duration::seconds(age_seconds))
            .unwrap()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap(),
    )
    .unwrap();
    let rows = records
        .iter()
        .map(|r| format!("{}\n", r.go_json(Mode::Marshal).unwrap()))
        .collect::<String>();
    let compressed = gzip(rows.as_bytes());
    let mut manifest = Manifest {
        schema_version: "1.0".into(),
        sequence,
        generated_at: now.clone(),
        record_count: records.len() as i64,
        records_sha256: records_hash(&records).unwrap(),
        sources: Some(vec![SourceState {
            name: "fixture".into(),
            last_success: Some(old),
            error: source_error.unwrap_or_default().into(),
            coverage: "selective".into(),
            ..Default::default()
        }]),
        coverage: Some(
            ["npm", "PyPI"]
                .into_iter()
                .map(|ecosystem| Coverage {
                    ecosystem: ecosystem.into(),
                    mode: "reports_and_selective_analysis".into(),
                    limitations: Some(vec!["Synthetic fixture".into()]),
                })
                .collect(),
        ),
        files: Some(vec![Artifact {
            path: "snapshot.json.gz".into(),
            sha256: sha256(&compressed),
            bytes: compressed.len() as i64,
            kind: "snapshot".into(),
            created_at: now,
            ..Default::default()
        }]),
        ..Default::default()
    };
    adjust(&mut manifest);
    let raw = serde_json::to_string(&manifest).unwrap();
    let signature = STANDARD.encode(signing.sign(raw.as_bytes()).to_bytes());
    let envelope = Envelope {
        manifest: serde_json::value::RawValue::from_string(raw).unwrap(),
        key_id: key_id(&key),
        signature,
    };
    struct Memory(BTreeMap<String, Vec<u8>>);
    impl Fetch for Memory {
        fn get(&self, u: &str, max: usize) -> anyhow::Result<Vec<u8>> {
            let bytes = self
                .0
                .get(u)
                .ok_or_else(|| anyhow::anyhow!("missing response"))?;
            anyhow::ensure!(bytes.len() <= max, "too large");
            Ok(bytes.clone())
        }
    }
    let responses = BTreeMap::from([
        (
            format!("{FEED}/latest.json"),
            serde_json::to_vec(&envelope).unwrap(),
        ),
        (format!("{FEED}/snapshot.json.gz"), compressed),
    ]);
    Store::new(home.into())
        .update(&Memory(responses), FEED, &key)
        .unwrap();
}
pub fn command(home: &Path, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_zoli"));
    command
        .env_clear()
        .env("HOME", home)
        .env("ZOLI_HOME", home)
        .args(args);
    // Keep ordinary process facilities available (DNS/TLS helpers and the
    // platform temporary directory) while still removing user configuration.
    if let Some(path) = std::env::var_os("PATH") {
        command.env("PATH", path);
    }
    if let Some(tmp) = std::env::var_os("TMPDIR") {
        command.env("TMPDIR", tmp);
    }
    command.output().unwrap()
}
pub fn result(output: Output, code: i32) -> Value {
    assert_eq!(
        output.status.code(),
        Some(code),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}
pub fn configure(home: &Path, change: impl FnOnce(&mut Value)) {
    let path = home.join("config.json");
    let mut config: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    change(&mut config);
    std::fs::write(path, serde_json::to_vec(&config).unwrap()).unwrap();
}
pub fn project(dir: &Path, url: &str, bytes: &[u8]) -> PathBuf {
    let root = json!({"name":"fixture-project","dependencies":{"fixture":"1.0.0"}});
    let lock = json!({"lockfileVersion":3,"packages":{"":root,"node_modules/fixture":{"version":"1.0.0","resolved":url,"integrity":integrity(bytes)}}});
    std::fs::write(dir.join("package.json"), serde_json::to_vec(&root).unwrap()).unwrap();
    let path = dir.join("package-lock.json");
    std::fs::write(&path, serde_json::to_vec(&lock).unwrap()).unwrap();
    path
}
pub fn ca() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/mock-registry/tls/ca.pem")
}
pub type Requests = Arc<Mutex<Vec<String>>>;
pub struct Server {
    pub origin: String,
    pub requests: Requests,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}
impl Server {
    pub fn new(
        response: impl Fn(&str) -> (u16, Vec<(String, String)>, Vec<u8>) + Send + 'static,
    ) -> Self {
        let cert = CertificateDer::from_pem_slice(include_bytes!(
            "../../../../testdata/mock-registry/tls/server.pem"
        ))
        .unwrap();
        let key = PrivateKeyDer::from_pem_slice(include_bytes!(
            "../../../../testdata/mock-registry/tls/server.key"
        ))
        .unwrap();
        let config = Arc::new(
            ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("https://{}", listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = stop.clone();
        let requests = Arc::new(Mutex::new(vec![]));
        let collected = requests.clone();
        let thread = thread::spawn(move || {
            while !thread_stop.load(Ordering::Relaxed) {
                let (socket, _) = match listener.accept() {
                    Ok(v) => v,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(_) => return,
                };
                // macOS may return an accepted socket that inherited the
                // listener's nonblocking flag; TLS reads must block normally.
                socket.set_nonblocking(false).unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                socket
                    .set_write_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut stream =
                    StreamOwned::new(ServerConnection::new(config.clone()).unwrap(), socket);
                let mut header = Vec::new();
                let mut byte = [0];
                while header.len() < 16_384 && !header.ends_with(b"\r\n\r\n") {
                    match stream.read(&mut byte) {
                        Ok(1) => header.push(byte[0]),
                        _ => break,
                    }
                }
                if !header.ends_with(b"\r\n\r\n") {
                    continue;
                }
                let header = String::from_utf8(header).unwrap();
                collected.lock().unwrap().push(header.clone());
                let (status, headers, body) = response(&header);
                let mut out = format!(
                    "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n",
                    body.len()
                );
                for (name, value) in headers {
                    out.push_str(&format!("{name}: {value}\r\n"));
                }
                out.push_str("\r\n");
                let _ = stream.write_all(out.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });
        Self {
            origin,
            requests,
            stop,
            thread: Some(thread),
        }
    }
    pub fn registry(&self) -> Value {
        json!({"url":format!("{}/npm",self.origin),"allow_private_network":true,"ca_file":ca()})
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
    }
}

// ---- Python adapter fixtures (Phase 3 milestones 4-5) ----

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

/// Synthetic wheel with an optional console entry point.
pub fn py_wheel(name: &str, source: &str, metadata_extra: &str, entry: Option<&str>) -> Vec<u8> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use sha2::Sha256;
    let dist_info = format!("{name}-1.0.dist-info");
    let metadata = format!("Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n{metadata_extra}");
    let mut files: Vec<(String, Vec<u8>)> = vec![
        (format!("{name}/__init__.py"), source.as_bytes().to_vec()),
        (format!("{dist_info}/METADATA"), metadata.into_bytes()),
        (
            format!("{dist_info}/WHEEL"),
            b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n".to_vec(),
        ),
    ];
    if let Some(entry) = entry {
        files.push((
            format!("{dist_info}/entry_points.txt"),
            format!("[console_scripts]\n{entry} = {name}:main\n").into_bytes(),
        ));
    }
    let mut record = String::new();
    for (path, data) in &files {
        record.push_str(&format!(
            "{path},sha256={},{}\n",
            URL_SAFE_NO_PAD.encode(Sha256::digest(data)),
            data.len()
        ));
    }
    record.push_str(&format!("{dist_info}/RECORD,,\n"));
    files.push((format!("{dist_info}/RECORD"), record.into_bytes()));
    let refs: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(n, d)| (n.as_str(), d.as_slice()))
        .collect();
    stored_zip(&refs)
}

pub fn py_digest(bytes: &[u8]) -> String {
    use sha2::Sha256;
    hex::encode(Sha256::digest(bytes))
}

pub struct PyIndexState {
    pub files: BTreeMap<String, Vec<u8>>,
    pub age_hours: i64,
    pub yanked: std::collections::BTreeSet<String>,
    pub listed_digest: BTreeMap<String, String>,
    pub on_download: Option<Arc<dyn Fn() + Send + Sync>>,
}
pub type PyShared = Arc<Mutex<PyIndexState>>;

pub fn py_state(files: BTreeMap<String, Vec<u8>>) -> PyShared {
    Arc::new(Mutex::new(PyIndexState {
        files,
        age_hours: 48,
        yanked: Default::default(),
        listed_digest: BTreeMap::new(),
        on_download: None,
    }))
}

/// Controlled HTTPS PEP 691 simple index over the synthetic wheels.
pub fn py_index(state: PyShared) -> Server {
    let self_state = state.clone();
    Server::new(move |request| {
        let path = request.split_whitespace().nth(1).unwrap().to_owned();
        let mut state = state.lock().unwrap();
        if let Some(filename) = path.strip_prefix("/packages/") {
            if let Some(hook) = state.on_download.take() {
                drop(state);
                hook();
                state = self_state.lock().unwrap();
            }
            return match state.files.get(filename) {
                Some(bytes) => (200, vec![], bytes.clone()),
                None => (404, vec![], vec![]),
            };
        }
        let Some(project) = path
            .strip_prefix("/simple/")
            .and_then(|rest| rest.strip_suffix('/'))
        else {
            return (404, vec![], vec![]);
        };
        let stamp = (time::OffsetDateTime::now_utc() - time::Duration::hours(state.age_hours))
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        let mut entries = Vec::new();
        for (filename, bytes) in &state.files {
            if !filename.starts_with(&format!("{project}-")) {
                continue;
            }
            let advertised = state
                .listed_digest
                .get(filename)
                .cloned()
                .unwrap_or_else(|| py_digest(bytes));
            entries.push((
                filename.clone(),
                advertised,
                state.yanked.contains(filename),
            ));
        }
        if entries.is_empty() {
            return (404, vec![], vec![]);
        }
        let files: Vec<Value> = entries
            .into_iter()
            .map(|(filename, advertised, yanked)| {
                json!({
                    "filename": filename,
                    "url": format!("../../packages/{filename}"),
                    "hashes": {"sha256": advertised},
                    "yanked": yanked,
                    "upload-time": stamp,
                })
            })
            .collect();
        (
            200,
            vec![],
            serde_json::to_vec(&json!({
                "meta": {"api-version": "1.0"},
                "name": project,
                "files": files,
            }))
            .unwrap(),
        )
    })
}

/// fixture (entry point, depends on child), child, devtool, plug.
pub fn py_standard_files() -> BTreeMap<String, Vec<u8>> {
    BTreeMap::from([
        (
            "fixture-1.0-py3-none-any.whl".into(),
            py_wheel(
                "fixture",
                "import child\nVALUE = 'approved'\n\ndef main():\n    print('hello from fixture')\n",
                "Requires-Python: >=3.9\nRequires-Dist: child>=1\n",
                Some("fixture-tool"),
            ),
        ),
        (
            "child-1.0-py3-none-any.whl".into(),
            py_wheel("child", "VALUE = 'child'\n", "", None),
        ),
        (
            "devtool-1.0-py3-none-any.whl".into(),
            py_wheel("devtool", "VALUE = 'devtool'\n", "", None),
        ),
        (
            "plug-1.0-py3-none-any.whl".into(),
            py_wheel("plug", "VALUE = 'plug'\n", "", None),
        ),
    ])
}

pub fn py_configure(home: &Path, server: &Server) {
    configure(home, |c| {
        c["registries"] = json!({"pypi":[{
            "url": server.origin,
            "allow_private_network": true,
            "ca_file": ca(),
        }]})
    });
}

pub fn py_requirements(project: &Path, files: &BTreeMap<String, Vec<u8>>, names: &[&str]) {
    let mut text = String::new();
    for name in names {
        let filename = format!("{name}-1.0-py3-none-any.whl");
        text.push_str(&format!(
            "{name}==1.0 --hash=sha256:{}\n",
            py_digest(&files[&filename])
        ));
    }
    std::fs::write(project.join("requirements.txt"), text).unwrap();
}

/// Resolve a real tool the way the doctor subprocess sees it: the
/// PATH `py_command` builds ($ZOLI_TEST_TOOLS_BIN first, then PATH),
/// absolute entries only. Tools may come from PATH or from
/// $ZOLI_TEST_TOOLS_BIN (a throwaway venv).
pub fn py_tool_path(name: &str) -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("ZOLI_TEST_TOOLS_BIN") {
        let candidate = Path::new(&dir).join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}

pub fn py_tool_available(name: &str) -> bool {
    py_tool_path(name).is_some()
}

/// (major, minor) from `<tool> --version`, parsed like doctor does.
pub fn py_tool_version(name: &str) -> Option<(u64, u64)> {
    let program = py_tool_path(name)?;
    let output = Command::new(&program).arg("--version").output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    text.split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .filter(|part| part.matches('.').count() >= 2)
        .find_map(|part| {
            let mut fields = part.split('.');
            Some((
                fields.next()?.parse::<u64>().ok()?,
                fields.next()?.parse::<u64>().ok()?,
            ))
        })
}

/// True when the tool is present at a version the guard supports
/// (mirrors doctor's ranges). Adapter tests skip on unsupported
/// versions too: a runner may ship e.g. Poetry 1.x or a newer uv
/// than the guard accepts, and the guard correctly refuses those.
pub fn py_tool_supported(name: &str) -> bool {
    match (name, py_tool_version(name)) {
        ("uv", Some((0, minor))) => (8..=13).contains(&minor),
        ("poetry", Some((2, _))) => true,
        ("pipx", Some((1, minor))) => minor >= 7,
        _ => false,
    }
}

pub fn py_command(home: &Path, project: &Path) -> Command {
    let mut path_entries: Vec<PathBuf> = Vec::new();
    if let Ok(dir) = std::env::var("ZOLI_TEST_TOOLS_BIN") {
        path_entries.push(PathBuf::from(dir));
    }
    if let Some(path) = std::env::var_os("PATH") {
        path_entries.extend(std::env::split_paths(&path));
    }
    let mut command = Command::new(env!("CARGO_BIN_EXE_zoli"));
    command
        .current_dir(project)
        .env_clear()
        .env("HOME", home)
        .env("ZOLI_HOME", home)
        .env("PATH", std::env::join_paths(path_entries).unwrap());
    command
}

pub fn py_audit(home: &Path) -> Vec<Value> {
    std::fs::read_to_string(home.join("log/audit.jsonl"))
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect()
}

pub fn py_import(target: &Path, module: &str) -> String {
    let output = Command::new("python3")
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("PYTHONPATH", target)
        .args(["-c", &format!("import {module}; print({module}.VALUE)")])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}
