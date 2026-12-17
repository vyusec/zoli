//! Approved Python index acquisition for Phase 3 wheels.
//!
//! Destinations come only from operator configuration: the index origin,
//! its explicitly approved artifact hosts, and — for the public PyPI index
//! only — `files.pythonhosted.org`, where PyPI serves its files. Redirects
//! are re-checked per hop by the shared HTTPS transport, credentials are
//! selected per hop from an optional netrc file, and bytes are returned
//! only after their SHA-256 matches a caller-pinned digest. This acquires
//! one exact wheel; dependency selection belongs to a later milestone and
//! nothing here authorizes installation.
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use std::path::Path;
use url::Url;
use zoli_intel::{
    feed::read_bounded,
    model::{GoTime, Identity, normalize_registry},
    net::{Endpoint, Http},
};

use crate::registry::Registry;

/// Public PyPI index base, included implicitly like public npm.
pub const PYPI_DEFAULT_INDEX: &str = "https://pypi.org";
const PYPI_ARTIFACT_HOST: &str = "https://files.pythonhosted.org";
const MAX_INDEX_BYTES: usize = 20 << 20;

struct NetrcEntry {
    machine: String,
    login: String,
    password: String,
}

/// Approved-index wheel acquisition; see the module documentation.
pub struct PythonIndexClient {
    indexes: Vec<Registry>,
    netrc: Vec<NetrcEntry>,
}

/// Canonical form of an approved Python index base: registry-normalized
/// with any trailing `/simple` removed. Feed identities and acquisition
/// must agree on this spelling.
pub fn canonical_index_url(url: &str) -> Result<String> {
    canonical_index(url)
}
fn canonical_index(url: &str) -> Result<String> {
    let normalized = normalize_registry(url)?;
    Ok(normalized
        .strip_suffix("/simple")
        .unwrap_or(&normalized)
        .to_owned())
}
fn endpoint_of(registry: &Registry) -> Endpoint {
    Endpoint {
        url: registry.url.clone(),
        allow_private_network: registry.allow_private_network,
        ca_file: registry.ca_file.clone(),
    }
}
/// Verify bytes against caller-pinned SHA-256 digests (lowercase hex).
pub fn verify_sha256(bytes: &[u8], allowed: &[String]) -> Result<()> {
    ensure!(!allowed.is_empty(), "no pinned SHA-256 digest supplied");
    for digest in allowed {
        ensure!(
            digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()),
            "pinned SHA-256 digest is malformed"
        );
    }
    let actual = hex::encode(Sha256::digest(bytes));
    ensure!(
        allowed.iter().any(|d| d.eq_ignore_ascii_case(&actual)),
        "wheel SHA-256 does not match the pinned digest"
    );
    Ok(())
}

impl PythonIndexClient {
    /// Build an explicit allowlist, retaining public PyPI as the implicit
    /// default index. No credentials are read implicitly.
    pub fn new(mut indexes: Vec<Registry>) -> Result<Self> {
        if !indexes
            .iter()
            .any(|r| canonical_index(&r.url).is_ok_and(|u| u == PYPI_DEFAULT_INDEX))
        {
            indexes.push(Registry {
                url: PYPI_DEFAULT_INDEX.into(),
                ..Default::default()
            });
        }
        for registry in &mut indexes {
            registry.url = canonical_index(&registry.url)?;
            endpoint_of(registry).parsed()?;
            for host in &registry.artifact_hosts {
                host.parsed()?;
            }
        }
        Ok(Self {
            indexes,
            netrc: vec![],
        })
    }
    /// Attach scoped credentials from an explicit netrc file. Entries apply
    /// only to their exact machine host over HTTPS, selected per redirect
    /// hop; values are never serialized or logged.
    pub fn with_netrc(mut self, path: &Path) -> Result<Self> {
        let bytes = read_bounded(path, 1 << 20)?;
        let text = std::str::from_utf8(&bytes).context("netrc is not UTF-8")?;
        let mut tokens = text.split_whitespace().peekable();
        let mut current: Option<NetrcEntry> = None;
        while let Some(token) = tokens.next() {
            match token {
                "machine" => {
                    if let Some(entry) = current.take() {
                        self.netrc.push(entry);
                    }
                    let machine = tokens.next().context("netrc machine without a host")?;
                    current = Some(NetrcEntry {
                        machine: machine.to_ascii_lowercase(),
                        login: String::new(),
                        password: String::new(),
                    });
                }
                "default" => {
                    bail!("netrc default entries are unsupported; scope credentials per machine")
                }
                "login" | "password" | "account" => {
                    let value = tokens.next().context("netrc credential without a value")?;
                    let entry = current
                        .as_mut()
                        .context("netrc credential outside a machine entry")?;
                    match token {
                        "login" => entry.login = value.to_owned(),
                        "password" => entry.password = value.to_owned(),
                        _ => {}
                    }
                }
                "macdef" => bail!("netrc macros are unsupported"),
                _ => bail!("unsupported netrc content"),
            }
        }
        if let Some(entry) = current.take() {
            self.netrc.push(entry);
        }
        for entry in &self.netrc {
            ensure!(
                !entry.machine.is_empty()
                    && !entry.login.is_empty()
                    && !entry.password.is_empty()
                    && !entry
                        .login
                        .chars()
                        .chain(entry.password.chars())
                        .any(char::is_control),
                "incomplete netrc credential entry"
            );
        }
        Ok(self)
    }
    fn authorization(&self, url: &Url) -> Result<Option<String>> {
        ensure!(
            url.scheme() == "https" && url.username().is_empty() && url.password().is_none(),
            "invalid HTTPS download destination"
        );
        let Some(host) = url.host_str() else {
            return Ok(None);
        };
        Ok(self
            .netrc
            .iter()
            .find(|e| e.machine == host.to_ascii_lowercase())
            .map(|e| {
                format!(
                    "Basic {}",
                    STANDARD.encode(format!("{}:{}", e.login, e.password))
                )
            }))
    }
    fn index_for(&self, identity: &Identity) -> Result<&Registry> {
        ensure!(
            identity.ecosystem == "PyPI",
            "Python acquisition requires a PyPI identity"
        );
        let wanted = canonical_index(&identity.registry)?;
        self.indexes
            .iter()
            .find(|r| r.url == wanted)
            .context("package index is not approved in Zoli configuration")
    }
    fn download_endpoints(&self, index: &Registry) -> Vec<Endpoint> {
        let mut endpoints = vec![endpoint_of(index)];
        endpoints.extend(index.artifact_hosts.clone());
        if index.url == PYPI_DEFAULT_INDEX && !endpoints.iter().any(|e| e.url == PYPI_ARTIFACT_HOST)
        {
            endpoints.push(Endpoint {
                url: PYPI_ARTIFACT_HOST.into(),
                allow_private_network: false,
                ca_file: None,
            });
        }
        endpoints
    }
    /// List every file the approved simple index advertises for this
    /// project. Requests the PEP 691 JSON API, whose entries carry
    /// `upload-time` (publish-age evidence) and yanked state; an index
    /// that answers with PEP 503 HTML instead is parsed as HTML and its
    /// entries simply have no upload time, which age policy treats as
    /// missing evidence. Listing selects nothing: callers must still
    /// bind filename, digest, yanked state and age before downloading,
    /// and [`PythonIndexClient::acquire_wheel_url`] re-verifies the
    /// pinned digest over the returned bytes. URLs may carry signed
    /// queries and must not be serialized into reports.
    pub fn list_files(&self, identity: &Identity) -> Result<Vec<IndexFile>> {
        let index = self.index_for(identity)?;
        let page = format!("{}/simple/{}/", index.url, identity.name);
        let http = Http::new(vec![endpoint_of(index)])?;
        let bytes = http.get_authenticated_accept(
            &page,
            MAX_INDEX_BYTES,
            Some("application/vnd.pypi.simple.v1+json"),
            |u| self.authorization(u),
        )?;
        let text = std::str::from_utf8(&bytes).context("simple index page is not UTF-8")?;
        if text.trim_start().starts_with('{') {
            parse_json_files(&page, text)
        } else {
            parse_html_files(&page, text)
        }
    }
    /// Download one exact wheel URL from an approved destination and verify
    /// its pinned SHA-256 before returning any bytes.
    pub fn acquire_wheel_url(
        &self,
        identity: &Identity,
        filename: &str,
        url: &str,
        allowed_sha256: &[String],
        max_bytes: usize,
    ) -> Result<Vec<u8>> {
        let index = self.index_for(identity)?;
        let parsed = Url::parse(url).context("invalid wheel download URL")?;
        ensure!(
            parsed.path_segments().and_then(|mut s| s.next_back()) == Some(filename),
            "wheel download URL does not name the exact requested file"
        );
        let http = Http::new(self.download_endpoints(index))?;
        let bytes = http.get_authenticated(url, max_bytes, |u| self.authorization(u))?;
        verify_sha256(&bytes, allowed_sha256)?;
        Ok(bytes)
    }
    /// Resolve one exact wheel filename through the approved simple index
    /// (PEP 503 HTML), then download and hash-verify it. The index page
    /// must advertise the pinned digest in the file link fragment; yanked
    /// files and ambiguous links refuse. No version or dependency
    /// selection happens here.
    pub fn acquire_wheel(
        &self,
        identity: &Identity,
        filename: &str,
        allowed_sha256: &[String],
        max_bytes: usize,
    ) -> Result<Vec<u8>> {
        ensure!(
            !allowed_sha256.is_empty(),
            "no pinned SHA-256 digest supplied"
        );
        let index = self.index_for(identity)?;
        let page = format!("{}/simple/{}/", index.url, identity.name);
        let http = Http::new(vec![endpoint_of(index)])?;
        let bytes = http.get_authenticated(&page, MAX_INDEX_BYTES, |u| self.authorization(u))?;
        let html = std::str::from_utf8(&bytes).context("simple index page is not UTF-8")?;
        let url = select_file_link(&page, html, filename, allowed_sha256)?;
        self.acquire_wheel_url(identity, filename, &url, allowed_sha256, max_bytes)
    }
}

/// One file advertised by an approved simple index. `url` is internal
/// acquisition state (it may carry a signed query); never serialize it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexFile {
    /// Exact advertised filename, e.g. `fixture-1.0-py3-none-any.whl`.
    pub filename: String,
    /// Absolute download URL resolved against the index page.
    pub url: String,
    /// Advertised SHA-256 (lowercase hex), when the index states one.
    pub sha256: Option<String>,
    /// Whether the index marks this file yanked.
    pub yanked: bool,
    /// PEP 691 `upload-time`, when stated and parseable. `None` is
    /// missing publish-age evidence, never an implicit pass.
    pub upload_time: Option<GoTime>,
}

const MAX_INDEX_FILES: usize = 100_000;

fn valid_digest(value: &str) -> Option<String> {
    (value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| value.to_ascii_lowercase())
}

fn parse_json_files(page: &str, text: &str) -> Result<Vec<IndexFile>> {
    let base = Url::parse(page)?;
    let value: serde_json::Value =
        serde_json::from_str(text).context("simple index JSON is malformed")?;
    let version = value["meta"]["api-version"]
        .as_str()
        .context("simple index JSON has no api-version")?;
    ensure!(
        version.starts_with("1."),
        "unsupported simple index JSON api-version"
    );
    let files = value["files"]
        .as_array()
        .context("simple index JSON has no files array")?;
    ensure!(
        files.len() <= MAX_INDEX_FILES,
        "simple index lists too many files"
    );
    let mut out = Vec::new();
    for file in files {
        let (Some(filename), Some(url)) = (file["filename"].as_str(), file["url"].as_str()) else {
            continue;
        };
        if filename.is_empty()
            || filename.chars().any(char::is_control)
            || url.chars().any(char::is_control)
        {
            continue;
        }
        let Ok(resolved) = base.join(url) else {
            continue;
        };
        if resolved.path_segments().and_then(|mut s| s.next_back()) != Some(filename) {
            continue;
        }
        let yanked = match &file["yanked"] {
            serde_json::Value::Bool(flag) => *flag,
            serde_json::Value::String(reason) => !reason.is_empty(),
            _ => false,
        };
        out.push(IndexFile {
            filename: filename.to_owned(),
            url: resolved.to_string(),
            sha256: file["hashes"]["sha256"].as_str().and_then(valid_digest),
            yanked,
            upload_time: file["upload-time"]
                .as_str()
                .and_then(|stamp| GoTime::parse(stamp).ok()),
        });
    }
    Ok(out)
}

fn parse_html_files(page: &str, html: &str) -> Result<Vec<IndexFile>> {
    let base = Url::parse(page)?;
    let anchor = regex::Regex::new(r#"(?is)<a\s[^>]*href\s*=\s*(?:"([^"]*)"|'([^']*)')[^>]*>"#)?;
    let mut out: Vec<IndexFile> = Vec::new();
    for capture in anchor.captures_iter(html) {
        ensure!(
            out.len() <= MAX_INDEX_FILES,
            "simple index lists too many files"
        );
        let whole = capture.get(0).map(|m| m.as_str()).unwrap_or_default();
        let href = capture
            .get(1)
            .or_else(|| capture.get(2))
            .map(|m| m.as_str())
            .unwrap_or_default()
            .replace("&amp;", "&");
        let Ok(url) = base.join(&href) else {
            continue;
        };
        let Some(filename) = url
            .path_segments()
            .and_then(|mut s| s.next_back())
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
        else {
            continue;
        };
        let sha256 = url
            .fragment()
            .unwrap_or_default()
            .split('&')
            .find_map(|part| part.strip_prefix("sha256="))
            .and_then(valid_digest);
        let mut clean = url.clone();
        clean.set_fragment(None);
        let file = IndexFile {
            filename,
            url: clean.to_string(),
            sha256,
            yanked: whole.to_ascii_lowercase().contains("data-yanked"),
            upload_time: None,
        };
        if !out.contains(&file) {
            out.push(file);
        }
    }
    Ok(out)
}

/// Find the single non-yanked link for `filename` whose `#sha256=` fragment
/// matches a pinned digest. Relative links resolve against the index page;
/// the resulting origin is checked again at download time.
fn select_file_link(
    page: &str,
    html: &str,
    filename: &str,
    allowed_sha256: &[String],
) -> Result<String> {
    let base = Url::parse(page)?;
    let anchor = regex::Regex::new(r#"(?is)<a\s[^>]*href\s*=\s*(?:"([^"]*)"|'([^']*)')[^>]*>"#)?;
    let mut matches: Vec<String> = Vec::new();
    let mut yanked_only = false;
    for capture in anchor.captures_iter(html) {
        let whole = capture.get(0).map(|m| m.as_str()).unwrap_or_default();
        let href = capture
            .get(1)
            .or_else(|| capture.get(2))
            .map(|m| m.as_str())
            .unwrap_or_default()
            .replace("&amp;", "&");
        let Ok(url) = base.join(&href) else {
            continue;
        };
        if url.path_segments().and_then(|mut s| s.next_back()) != Some(filename) {
            continue;
        }
        if whole.to_ascii_lowercase().contains("data-yanked") {
            yanked_only = true;
            continue;
        }
        let fragment = url.fragment().unwrap_or_default();
        let digest = fragment
            .split('&')
            .find_map(|part| part.strip_prefix("sha256="));
        // A relisted file may appear with several digests; only a link
        // advertising a pinned digest is a candidate.
        if !digest.is_some_and(|d| allowed_sha256.iter().any(|a| a.eq_ignore_ascii_case(d))) {
            continue;
        }
        let mut clean = url.clone();
        clean.set_fragment(None);
        let clean = clean.to_string();
        if !matches.contains(&clean) {
            matches.push(clean);
        }
    }
    ensure!(
        matches.len() == 1,
        "{}",
        if yanked_only && matches.is_empty() {
            "requested wheel file is yanked on the approved index"
        } else if matches.is_empty() {
            "requested wheel file is not listed on the approved index with the pinned SHA-256"
        } else {
            "simple index lists the requested wheel ambiguously"
        }
    );
    Ok(matches.remove(0))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    fn identity() -> Identity {
        Identity {
            ecosystem: "PyPI".into(),
            name: "fixture".into(),
            version: "1.0".into(),
            registry: "https://pypi.org".into(),
            ..Default::default()
        }
    }
    #[test]
    fn sha256_pin_must_match() {
        let digest = hex::encode(Sha256::digest(b"wheel"));
        verify_sha256(b"wheel", std::slice::from_ref(&digest)).unwrap();
        assert!(verify_sha256(b"other", &[digest]).is_err());
        assert!(verify_sha256(b"wheel", &[]).is_err());
        assert!(verify_sha256(b"wheel", &["zz".into()]).is_err());
    }
    #[test]
    fn index_link_selection_is_exact_and_hash_bound() {
        let digest = "a".repeat(64);
        let page = "https://pypi.org/simple/fixture/";
        let html = format!(
            r#"<a href="../../packages/aa/fixture-1.0-py3-none-any.whl#sha256={digest}">fixture-1.0-py3-none-any.whl</a>
               <a href="../../packages/bb/fixture-1.0.tar.gz#sha256={digest}">sdist</a>"#
        );
        let url = select_file_link(
            page,
            &html,
            "fixture-1.0-py3-none-any.whl",
            std::slice::from_ref(&digest),
        )
        .unwrap();
        assert_eq!(
            url,
            "https://pypi.org/packages/aa/fixture-1.0-py3-none-any.whl"
        );
        // Wrong advertised hash, yanked file and absence all refuse.
        assert!(
            select_file_link(
                page,
                &html,
                "fixture-1.0-py3-none-any.whl",
                &["b".repeat(64)]
            )
            .is_err()
        );
        let yanked = html.replace("<a href", "<a data-yanked=\"bad\" href");
        assert!(
            select_file_link(
                page,
                &yanked,
                "fixture-1.0-py3-none-any.whl",
                std::slice::from_ref(&digest)
            )
            .is_err()
        );
        assert!(select_file_link(page, &html, "fixture-2.0-py3-none-any.whl", &[digest]).is_err());
    }
    #[test]
    fn json_listing_carries_yanked_and_upload_time() {
        let digest = "a".repeat(64);
        let text = format!(
            r#"{{"meta":{{"api-version":"1.0"}},"name":"fixture","files":[
              {{"filename":"fixture-1.0-py3-none-any.whl","url":"../../packages/fixture-1.0-py3-none-any.whl","hashes":{{"sha256":"{digest}"}},"yanked":false,"upload-time":"2026-10-01T12:00:00Z"}},
              {{"filename":"fixture-1.0.tar.gz","url":"../../packages/fixture-1.0.tar.gz","hashes":{{"sha256":"{digest}"}},"yanked":"bad release"}},
              {{"filename":"fixture-2.0-py3-none-any.whl","url":"../../packages/other.whl","hashes":{{}}}}
            ]}}"#
        );
        let files = parse_json_files("https://pypi.org/simple/fixture/", &text).unwrap();
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].sha256.as_deref(), Some(digest.as_str()));
        assert!(!files[0].yanked);
        assert!(files[0].upload_time.is_some());
        assert!(files[1].yanked);
        assert!(files[1].upload_time.is_none());
        assert!(parse_json_files("https://pypi.org/simple/fixture/", "{}").is_err());
    }
    #[test]
    fn html_listing_has_no_upload_time_evidence() {
        let digest = "b".repeat(64);
        let html = format!(
            r#"<a href="../../packages/fixture-1.0-py3-none-any.whl#sha256={digest}">x</a>
               <a data-yanked="bad" href="../../packages/fixture-0.9-py3-none-any.whl#sha256={digest}">y</a>"#
        );
        let files = parse_html_files("https://pypi.org/simple/fixture/", &html).unwrap();
        assert_eq!(files.len(), 2);
        assert!(files.iter().all(|f| f.upload_time.is_none()));
        assert!(!files[0].yanked && files[1].yanked);
    }
    #[test]
    fn unapproved_index_and_url_credentials_refuse() {
        let client = PythonIndexClient::new(vec![]).unwrap();
        let mut id = identity();
        id.registry = "https://unapproved.example.invalid".into();
        assert!(client.index_for(&id).is_err());
        assert!(
            client
                .authorization(&Url::parse("https://user:secret@pypi.org/x").unwrap())
                .is_err()
        );
    }
    #[test]
    fn netrc_credentials_are_host_scoped() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            file.path(),
            "machine index.example.invalid login user password secret\n",
        )
        .unwrap();
        let client = PythonIndexClient::new(vec![])
            .unwrap()
            .with_netrc(file.path())
            .unwrap();
        let auth = client
            .authorization(&Url::parse("https://index.example.invalid/simple/x/").unwrap())
            .unwrap()
            .unwrap();
        assert!(auth.starts_with("Basic "));
        assert!(
            client
                .authorization(&Url::parse("https://pypi.org/simple/x/").unwrap())
                .unwrap()
                .is_none()
        );
    }
}
