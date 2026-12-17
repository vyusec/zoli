//! Poetry project/lock reading for the guarded Poetry adapter
//! (Phase 3 milestone 5).
//!
//! This module only parses `pyproject.toml` and `poetry.lock` as data.
//! It never executes Poetry, a build backend or project code. The
//! guarded adapter assesses the exact locked wheel set, then runs real
//! Poetry in a private staging copy whose only package source is a
//! loopback index serving the approved wheelhouse. Staging rewrites
//! the source table, so the lock `content-hash` must be recomputed
//! exactly as Poetry 2.x computes it; [`content_hash`] is that
//! algorithm, pinned by a fixture generated with Poetry 2.5.3.

use crate::selection::{Marker, TargetEnvironment, normalize_extra, normalize_name};
use anyhow::{Context, Result, bail, ensure};
use std::collections::{BTreeMap, BTreeSet};

/// One `[[package]]` entry from `poetry.lock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoetryPackage {
    /// Distribution name as written in the lock.
    pub name: String,
    /// Locked version.
    pub version: String,
    /// Whether the package is only installed via an extra.
    pub optional: bool,
    /// Dependency groups the package belongs to.
    pub groups: Vec<String>,
    /// Package-level environment marker, when present.
    pub markers: Option<String>,
    /// Locked files as `(filename, sha256 hex)`.
    pub files: Vec<(String, String)>,
    /// Locked source, when the package did not come from PyPI.
    pub source: Option<PoetrySource>,
}

/// A locked package source (`[package.source]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoetrySource {
    /// Source type: `legacy`, `git`, `directory`, `file`, `url`, …
    pub kind: String,
    /// Source URL or path, when present.
    pub url: Option<String>,
    /// Source name/reference, when present.
    pub reference: Option<String>,
}

/// A parsed Poetry project: pyproject, lock and derived indexes.
#[derive(Debug)]
pub struct PoetryProject {
    pyproject: toml::Value,
    lock: toml::Value,
    /// Lock format version, e.g. `2.1`.
    pub lock_version: String,
    /// Every locked package, in lock order.
    pub packages: Vec<PoetryPackage>,
    /// Declared `[[tool.poetry.source]]` entries as `(name, url)`.
    pub sources: Vec<(String, String)>,
    /// Group name to whether the group is optional.
    pub group_optional: BTreeMap<String, bool>,
    /// Extra name to normalized dependency names it selects.
    pub extras: BTreeMap<String, BTreeSet<String>>,
}

fn text(value: Option<&toml::Value>, what: &str) -> Result<String> {
    value
        .and_then(toml::Value::as_str)
        .map(str::to_owned)
        .with_context(|| format!("poetry input: {what} must be a string"))
}

fn dependency_name(spec: &str) -> Option<String> {
    let name: String = spec
        .trim()
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .collect();
    (!name.is_empty()).then(|| normalize_name(&name))
}

impl PoetryProject {
    /// Parse pyproject and lock text. Bounded by the caller reading
    /// the files; this rejects structurally incomplete locks rather
    /// than guessing missing pins.
    pub fn parse(pyproject_text: &str, lock_text: &str) -> Result<Self> {
        let pyproject: toml::Value =
            toml::from_str(pyproject_text).context("pyproject.toml is not valid TOML")?;
        let lock: toml::Value =
            toml::from_str(lock_text).context("poetry.lock is not valid TOML")?;
        let metadata = lock
            .get("metadata")
            .and_then(toml::Value::as_table)
            .context("poetry.lock has no [metadata] table")?;
        let lock_version = text(metadata.get("lock-version"), "metadata.lock-version")?;
        ensure!(
            lock_version.starts_with("2."),
            "guarded poetry supports lock-version 2.x; this lock is {lock_version}"
        );
        ensure!(
            metadata
                .get("content-hash")
                .and_then(toml::Value::as_str)
                .is_some_and(|hash| hash.len() == 64),
            "poetry.lock metadata.content-hash is missing or malformed"
        );
        let entries = lock
            .get("package")
            .and_then(toml::Value::as_array)
            .context("poetry.lock has no [[package]] entries")?;
        ensure!(entries.len() <= 10_000, "poetry.lock has too many packages");
        let mut packages = Vec::new();
        for entry in entries {
            let table = entry
                .as_table()
                .context("poetry.lock [[package]] must be a table")?;
            let name = text(table.get("name"), "package.name")?;
            let version = text(table.get("version"), "package.version")?;
            let optional = table
                .get("optional")
                .and_then(toml::Value::as_bool)
                .unwrap_or(false);
            let groups = table
                .get("groups")
                .and_then(toml::Value::as_array)
                .map(|groups| {
                    groups
                        .iter()
                        .filter_map(toml::Value::as_str)
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                })
                .filter(|groups| !groups.is_empty())
                .unwrap_or_else(|| vec!["main".to_owned()]);
            let markers = table
                .get("markers")
                .and_then(toml::Value::as_str)
                .map(str::to_owned);
            let file_entries = table
                .get("files")
                .and_then(toml::Value::as_array)
                .with_context(|| {
                    format!("poetry.lock package {name} has no files list; regenerate the lock")
                })?;
            let mut files = Vec::new();
            for file in file_entries {
                let file = file
                    .as_table()
                    .context("poetry.lock package files must be tables")?;
                let filename = text(file.get("file"), "package.files.file")?;
                let hash = text(file.get("hash"), "package.files.hash")?;
                let digest = hash
                    .strip_prefix("sha256:")
                    .filter(|digest| {
                        digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit())
                    })
                    .with_context(|| {
                        format!("poetry.lock file {filename} has no SHA-256 hash pin")
                    })?;
                files.push((filename, digest.to_ascii_lowercase()));
            }
            ensure!(
                !files.is_empty(),
                "poetry.lock package {name} lists no files"
            );
            let source = table
                .get("source")
                .and_then(toml::Value::as_table)
                .map(|source| {
                    Ok::<_, anyhow::Error>(PoetrySource {
                        kind: text(source.get("type"), "package.source.type")?,
                        url: source
                            .get("url")
                            .and_then(toml::Value::as_str)
                            .map(str::to_owned),
                        reference: source
                            .get("reference")
                            .and_then(toml::Value::as_str)
                            .map(str::to_owned),
                    })
                })
                .transpose()?;
            packages.push(PoetryPackage {
                name,
                version,
                optional,
                groups,
                markers,
                files,
                source,
            });
        }

        let tool_poetry = pyproject.get("tool").and_then(|tool| tool.get("poetry"));
        let mut sources = Vec::new();
        if let Some(declared) = tool_poetry
            .and_then(|poetry| poetry.get("source"))
            .and_then(toml::Value::as_array)
        {
            for source in declared {
                let source = source
                    .as_table()
                    .context("[[tool.poetry.source]] must be a table")?;
                sources.push((
                    text(source.get("name"), "tool.poetry.source.name")?,
                    text(source.get("url"), "tool.poetry.source.url")?,
                ));
            }
        }
        let mut group_optional = BTreeMap::from([("main".to_owned(), false)]);
        if let Some(groups) = tool_poetry
            .and_then(|poetry| poetry.get("group"))
            .and_then(toml::Value::as_table)
        {
            for (name, group) in groups {
                let optional = group
                    .get("optional")
                    .and_then(toml::Value::as_bool)
                    .unwrap_or(false);
                group_optional.insert(name.clone(), optional);
            }
        }
        if let Some(groups) = pyproject
            .get("dependency-groups")
            .and_then(toml::Value::as_table)
        {
            for name in groups.keys() {
                group_optional.entry(name.clone()).or_insert(false);
            }
        }
        for package in &packages {
            for group in &package.groups {
                group_optional.entry(group.clone()).or_insert(false);
            }
        }

        let mut extras: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut record = |extra: &str, specs: Option<&toml::Value>| {
            if let Some(specs) = specs.and_then(toml::Value::as_array) {
                let names: BTreeSet<String> = specs
                    .iter()
                    .filter_map(toml::Value::as_str)
                    .filter_map(dependency_name)
                    .collect();
                extras
                    .entry(normalize_extra(extra))
                    .or_default()
                    .extend(names);
            }
        };
        if let Some(declared) = tool_poetry
            .and_then(|poetry| poetry.get("extras"))
            .and_then(toml::Value::as_table)
        {
            for (extra, specs) in declared {
                record(extra, Some(specs));
            }
        }
        if let Some(declared) = pyproject
            .get("project")
            .and_then(|project| project.get("optional-dependencies"))
            .and_then(toml::Value::as_table)
        {
            for (extra, specs) in declared {
                record(extra, Some(specs));
            }
        }

        Ok(Self {
            pyproject,
            lock,
            lock_version,
            packages,
            sources,
            group_optional,
            extras,
        })
    }

    /// Groups Poetry installs by default: `main` plus every
    /// non-optional group.
    pub fn default_groups(&self) -> BTreeSet<String> {
        self.group_optional
            .iter()
            .filter(|(_, optional)| !**optional)
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// The locked packages Poetry would install for the selected
    /// groups/extras on the target: group membership, optional
    /// packages only via a selected extra, and package markers
    /// evaluated against the target. Duplicate names in the selected
    /// set refuse, because one environment cannot hold both.
    pub fn selected<'a>(
        &'a self,
        groups: &BTreeSet<String>,
        extras: &BTreeSet<String>,
        target: &TargetEnvironment,
    ) -> Result<Vec<&'a PoetryPackage>> {
        let extra_packages: BTreeSet<&str> = extras
            .iter()
            .flat_map(|extra| {
                self.extras
                    .get(&normalize_extra(extra))
                    .into_iter()
                    .flatten()
                    .map(String::as_str)
            })
            .collect();
        let mut selected = Vec::new();
        let mut seen: BTreeMap<String, &str> = BTreeMap::new();
        for package in &self.packages {
            if !package.groups.iter().any(|group| groups.contains(group)) {
                continue;
            }
            if package.optional && !extra_packages.contains(normalize_name(&package.name).as_str())
            {
                continue;
            }
            if let Some(markers) = &package.markers {
                let marker = Marker::parse(markers).map_err(|error| {
                    anyhow::anyhow!(
                        "poetry.lock package {} has an unsupported marker {markers:?}: {error}",
                        package.name
                    )
                })?;
                let applies = marker.evaluate(target, "")
                    || extras.iter().any(|extra| marker.evaluate(target, extra));
                if !applies {
                    continue;
                }
            }
            let normalized = normalize_name(&package.name);
            if let Some(previous) = seen.insert(normalized, &package.version) {
                bail!(
                    "poetry.lock selects two versions of {} ({previous} and {}) for this target; refusing",
                    package.name,
                    package.version
                );
            }
            selected.push(package);
        }
        ensure!(
            !selected.is_empty(),
            "poetry selection is empty for the requested groups/extras"
        );
        Ok(selected)
    }

    /// Private staging copies: the only package source is the
    /// approved loopback index, every locked package points at it,
    /// and the lock content-hash is recomputed for the staged
    /// pyproject. Dependencies, extras and groups are unchanged.
    pub fn stage(&self, index_url: &str) -> Result<(String, String)> {
        let mut pyproject = self.pyproject.clone();
        let root = pyproject
            .as_table_mut()
            .context("pyproject.toml root must be a table")?;
        let tool = root
            .entry("tool".to_owned())
            .or_insert_with(|| toml::Value::Table(toml::Table::new()))
            .as_table_mut()
            .context("pyproject [tool] must be a table")?;
        let poetry = tool
            .entry("poetry".to_owned())
            .or_insert_with(|| toml::Value::Table(toml::Table::new()))
            .as_table_mut()
            .context("pyproject [tool.poetry] must be a table")?;
        let mut source = toml::Table::new();
        source.insert("name".into(), toml::Value::String("zoli-approved".into()));
        source.insert("url".into(), toml::Value::String(index_url.to_owned()));
        source.insert("priority".into(), toml::Value::String("primary".into()));
        poetry.insert(
            "source".into(),
            toml::Value::Array(vec![toml::Value::Table(source)]),
        );
        // Other tools' source tables cannot influence Poetry, but a
        // staged copy should not carry alternate index definitions.
        tool.remove("uv");

        let mut lock = self.lock.clone();
        let hash = content_hash(&pyproject)?;
        let lock_root = lock
            .as_table_mut()
            .context("poetry.lock root must be a table")?;
        if let Some(packages) = lock_root
            .get_mut("package")
            .and_then(toml::Value::as_array_mut)
        {
            for package in packages {
                if let Some(package) = package.as_table_mut() {
                    let mut source = toml::Table::new();
                    source.insert("type".into(), toml::Value::String("legacy".into()));
                    source.insert("url".into(), toml::Value::String(index_url.to_owned()));
                    source.insert(
                        "reference".into(),
                        toml::Value::String("zoli-approved".into()),
                    );
                    package.insert("source".into(), toml::Value::Table(source));
                }
            }
        }
        let metadata = lock_root
            .get_mut("metadata")
            .and_then(toml::Value::as_table_mut)
            .context("poetry.lock has no [metadata] table")?;
        metadata.insert("content-hash".into(), toml::Value::String(hash));
        Ok((
            toml::to_string(&pyproject).context("cannot serialize staged pyproject.toml")?,
            toml::to_string(&lock).context("cannot serialize staged poetry.lock")?,
        ))
    }
}

/// Poetry 2.x lock content-hash: SHA-256 of the relevant pyproject
/// content serialized as Python `json.dumps(..., sort_keys=True)`.
pub fn content_hash(pyproject: &toml::Value) -> Result<String> {
    let project = pyproject.get("project");
    let group_content = pyproject.get("dependency-groups");
    let tool_poetry = pyproject.get("tool").and_then(|tool| tool.get("poetry"));

    let mut relevant_project = serde_json::Map::new();
    for key in ["requires-python", "dependencies", "optional-dependencies"] {
        if let Some(data) = project.and_then(|project| project.get(key)) {
            relevant_project.insert(key.into(), to_json(data)?);
        }
    }
    let group_json = match group_content {
        Some(groups) if groups.as_table().is_some_and(|table| !table.is_empty()) => {
            Some(to_json(groups)?)
        }
        _ => None,
    };
    let mut relevant_poetry = serde_json::Map::new();
    for key in [
        "dependencies",
        "source",
        "extras",
        "dev-dependencies",
        "group",
    ] {
        let data = tool_poetry.and_then(|poetry| poetry.get(key));
        let legacy = key != "group";
        if data.is_none() && (!legacy || !relevant_project.is_empty() || group_json.is_some()) {
            continue;
        }
        relevant_poetry.insert(
            key.into(),
            data.map(to_json)
                .transpose()?
                .unwrap_or(serde_json::Value::Null),
        );
    }
    let mut relevant = serde_json::Map::new();
    if !relevant_project.is_empty() {
        relevant.insert("project".into(), relevant_project.into());
    }
    if let Some(groups) = group_json {
        relevant.insert("dependency-groups".into(), groups);
    }
    let relevant = if relevant.is_empty() {
        serde_json::Value::Object(relevant_poetry)
    } else {
        relevant.insert(
            "tool".into(),
            serde_json::json!({"poetry": relevant_poetry}),
        );
        serde_json::Value::Object(relevant)
    };
    Ok(zoli_intel::feed::sha256(python_json(&relevant).as_bytes()))
}

fn to_json(value: &toml::Value) -> Result<serde_json::Value> {
    Ok(match value {
        toml::Value::String(text) => text.clone().into(),
        toml::Value::Integer(number) => (*number).into(),
        toml::Value::Float(number) => serde_json::Number::from_f64(*number)
            .map(serde_json::Value::Number)
            .context("pyproject float is not finite")?,
        toml::Value::Boolean(flag) => (*flag).into(),
        toml::Value::Datetime(_) => {
            bail!("pyproject datetime values in dependency content are unsupported")
        }
        toml::Value::Array(items) => items
            .iter()
            .map(to_json)
            .collect::<Result<Vec<_>>>()?
            .into(),
        toml::Value::Table(table) => table
            .iter()
            .map(|(key, value)| Ok((key.clone(), to_json(value)?)))
            .collect::<Result<serde_json::Map<_, _>>>()?
            .into(),
    })
}

/// Python `json.dumps(value, sort_keys=True)` with default separators
/// and `ensure_ascii=True`.
fn python_json(value: &serde_json::Value) -> String {
    let mut out = String::new();
    write_python_json(value, &mut out);
    out
}

fn write_python_json(value: &serde_json::Value, out: &mut String) {
    match value {
        serde_json::Value::Null => out.push_str("null"),
        serde_json::Value::Bool(flag) => out.push_str(if *flag { "true" } else { "false" }),
        serde_json::Value::Number(number) => out.push_str(&number.to_string()),
        serde_json::Value::String(text) => write_python_string(text, out),
        serde_json::Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                write_python_json(item, out);
            }
            out.push(']');
        }
        serde_json::Value::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            out.push('{');
            for (index, (key, value)) in entries.into_iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                write_python_string(key, out);
                out.push_str(": ");
                write_python_json(value, out);
            }
            out.push('}');
        }
    }
}

fn write_python_string(text: &str, out: &mut String) {
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            character if (character as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", character as u32));
            }
            character if character.is_ascii() => out.push(character),
            character => {
                let mut units = [0u16; 2];
                for unit in character.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const PYPROJECT: &str = r#"
[tool.poetry]
name = "demo"
version = "0.1.0"
description = ""
authors = ["T <t@example.com>"]
package-mode = false

[tool.poetry.dependencies]
python = ">=3.9"
fixture = "1.0"

[[tool.poetry.source]]
name = "local"
url = "http://127.0.0.1:8791/simple"
priority = "primary"

[build-system]
requires = ["poetry-core"]
build-backend = "poetry.core.masonry.api"
"#;

    const LOCK: &str = r#"
[[package]]
name = "child"
version = "1.0"
description = ""
optional = false
python-versions = "*"
groups = ["main"]
files = [
    {file = "child-1.0-py3-none-any.whl", hash = "sha256:67537ec6369bcfe12b7b66d02014cecfd719fb52829dad4ef0cae587a81d96f7"},
]

[package.source]
type = "legacy"
url = "http://127.0.0.1:8791/simple"
reference = "local"

[[package]]
name = "fixture"
version = "1.0"
description = ""
optional = false
python-versions = ">=3.9"
groups = ["main"]
files = [
    {file = "fixture-1.0-py3-none-any.whl", hash = "sha256:3a8fd0b86b1c9e05abc8a31d8e52bdbf151411f18ed7756ec9e17cee021f3801"},
]

[package.dependencies]
child = ">=1"

[package.source]
type = "legacy"
url = "http://127.0.0.1:8791/simple"
reference = "local"

[metadata]
lock-version = "2.1"
python-versions = ">=3.9"
content-hash = "b9863afb4ac530e16cb6434ede9f4081aa3e11b62d478ad4313297c1cfa5d79d"
"#;

    #[test]
    fn content_hash_matches_poetry_2_5_3_fixture() {
        let pyproject: toml::Value = toml::from_str(PYPROJECT).unwrap();
        assert_eq!(
            content_hash(&pyproject).unwrap(),
            "b9863afb4ac530e16cb6434ede9f4081aa3e11b62d478ad4313297c1cfa5d79d"
        );
    }

    #[test]
    fn parse_and_stage_rewrites_only_sources() {
        let project = PoetryProject::parse(PYPROJECT, LOCK).unwrap();
        assert_eq!(project.packages.len(), 2);
        assert_eq!(
            project.sources,
            vec![("local".into(), "http://127.0.0.1:8791/simple".into())]
        );
        let (pyproject, lock) = project.stage("http://127.0.0.1:9999/simple").unwrap();
        assert!(pyproject.contains("zoli-approved"));
        assert!(!pyproject.contains("8791"));
        assert!(lock.contains("127.0.0.1:9999"));
        assert!(!lock.contains("8791"));
        // The staged lock parses and its content-hash matches the
        // staged pyproject under Poetry's algorithm.
        let staged = PoetryProject::parse(&pyproject, &lock).unwrap();
        let staged_pyproject: toml::Value = toml::from_str(&pyproject).unwrap();
        let staged_lock: toml::Value = toml::from_str(&lock).unwrap();
        assert_eq!(
            staged_lock["metadata"]["content-hash"].as_str().unwrap(),
            content_hash(&staged_pyproject).unwrap()
        );
        assert_eq!(staged.packages.len(), 2);
    }

    #[test]
    fn stage_preserves_extras_and_groups() {
        let pyproject = PYPROJECT.replace(
            "fixture = \"1.0\"",
            "fixture = \"1.0\"\nplug = {version = \"1.0\", optional = true}",
        ) + "\n[tool.poetry.extras]\nplug = [\"plug\"]\n";
        let project = PoetryProject::parse(&pyproject, LOCK).unwrap();
        assert!(project.extras.contains_key("plug"));
        let (staged, _) = project.stage("http://127.0.0.1:9999/simple").unwrap();
        assert!(staged.contains("extras"), "{staged}");
        assert!(staged.contains("plug"), "{staged}");
    }
}
