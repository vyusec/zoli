//! Complete Python dependency selection accounting (Phase 3 milestone 3).
//!
//! Given an explicit target environment, root requests (with extras) and
//! an exact pinned set of distributions with their wheel metadata, this
//! module proves — or refuses — that every applicable `Requires-Dist`
//! is satisfied by exactly one selected distribution, that requested
//! extras exist and propagate transitively, that environment markers
//! were evaluated against the stated target, and that each wheel's tags
//! and `Requires-Python` agree with that target. Anything missing,
//! extra, conflicting or unsupported is a visible gap and the report is
//! incomplete; nothing is silently dropped.
//!
//! This is selection accounting only. It does not resolve versions from
//! an index, download, install, execute Python or run a build backend;
//! guarded pip execution is milestone 4. Version/specifier semantics are
//! PEP 440 ([`zoli_intel::pep440`]), not the Go feed comparator in
//! `zoli_intel::pypi`, whose quirks exist for verdict parity and must
//! not decide what pip would accept.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use zoli_intel::pep440::{SpecifierSet, Version};

/// Maximum distributions in one selection.
pub const MAX_DISTRIBUTIONS: usize = 10_000;
/// Maximum total `Requires-Dist` entries across a selection.
pub const MAX_REQUIREMENTS: usize = 100_000;
/// Maximum bytes in one requirement string.
pub const MAX_REQUIREMENT_BYTES: usize = 8_192;

/// PEP 503 name normalization: lowercase, runs of `-_.` become `-`.
pub fn normalize_name(name: &str) -> String {
    normalize(name)
}
/// PEP 685 extra normalization: same rule as distribution names.
pub fn normalize_extra(extra: &str) -> String {
    normalize(extra)
}
fn normalize(value: &str) -> String {
    let mut out = String::new();
    let mut separator = false;
    for c in value.chars() {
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
fn valid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && name.len() <= 200
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}
fn valid_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 64
        && tag
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// The interpreter/platform a selection must agree with. Every field is
/// explicit: selection never guesses the host environment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetEnvironment {
    /// `major.minor`, e.g. `3.12` (PEP 508 `python_version`).
    pub python_version: String,
    /// Full interpreter version, e.g. `3.12.4`.
    pub python_full_version: String,
    /// PEP 508 `implementation_name`, e.g. `cpython`.
    pub implementation_name: String,
    /// PEP 508 `implementation_version`.
    pub implementation_version: String,
    /// Wheel implementation tag prefix, e.g. `cp` or `pp`.
    pub implementation_tag: String,
    /// PEP 508 `os_name`, e.g. `posix` or `nt`.
    pub os_name: String,
    /// PEP 508 `sys_platform`, e.g. `linux`, `darwin`, `win32`.
    pub sys_platform: String,
    /// PEP 508 `platform_machine`, e.g. `x86_64`.
    pub platform_machine: String,
    /// PEP 508 `platform_system`, e.g. `Linux`.
    pub platform_system: String,
    /// PEP 508 `platform_release` (may be empty).
    pub platform_release: String,
    /// PEP 508 `platform_version` (may be empty).
    pub platform_version: String,
    /// PEP 508 `platform_python_implementation`, e.g. `CPython`.
    pub platform_python_implementation: String,
    /// ABI tags the target accepts beyond `none`/`abi3` rules, e.g.
    /// `cp312`. Free-threaded targets list e.g. `cp313t`.
    pub abi_tags: Vec<String>,
    /// Platform tags the target accepts, e.g. `manylinux_2_17_x86_64`.
    /// Older `manylinux`/`musllinux`/`macosx` wheels for the same
    /// architecture are accepted by the family rules in this module;
    /// `any` is always accepted.
    pub platform_tags: Vec<String>,
}

impl TargetEnvironment {
    fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        let short = Version::parse(&self.python_version);
        match &short {
            Ok(v)
                if v.release().len() == 2
                    && v.epoch() == 0
                    && !v.is_prerelease()
                    && !v.is_postrelease()
                    && !v.is_local() => {}
            _ => problems.push("python_version must be major.minor".into()),
        }
        match (Version::parse(&self.python_full_version), &short) {
            (Ok(full), Ok(short))
                if full.release().len() >= 2
                    && short.release().len() == 2
                    && full.epoch() == 0
                    && !full.is_local()
                    && full.release()[..2] == short.release()[..2] => {}
            _ => problems.push("python_full_version must extend python_version".into()),
        }
        if Version::parse(&self.implementation_version).is_err() {
            problems.push("implementation_version must be a PEP 440 version".into());
        }
        for (field, value, required) in [
            ("implementation_name", &self.implementation_name, true),
            ("implementation_tag", &self.implementation_tag, true),
            ("os_name", &self.os_name, true),
            ("sys_platform", &self.sys_platform, true),
            ("platform_machine", &self.platform_machine, true),
            ("platform_system", &self.platform_system, true),
            ("platform_release", &self.platform_release, false),
            ("platform_version", &self.platform_version, false),
            (
                "platform_python_implementation",
                &self.platform_python_implementation,
                true,
            ),
        ] {
            if value.len() > 128
                || value.chars().any(char::is_control)
                || (required && value.is_empty())
            {
                problems.push(format!("{field} is empty, oversized or contains controls"));
            }
        }
        if !self
            .implementation_tag
            .bytes()
            .all(|b| b.is_ascii_lowercase())
            || self.implementation_tag.len() > 8
        {
            problems.push("implementation_tag must be a short lowercase tag".into());
        }
        if self.platform_tags.is_empty() || self.platform_tags.len() > 64 {
            problems.push("platform_tags must name 1 to 64 accepted platform tags".into());
        }
        if self.abi_tags.len() > 64 {
            problems.push("abi_tags exceeds 64 entries".into());
        }
        for tag in self.abi_tags.iter().chain(&self.platform_tags) {
            if !valid_tag(tag) {
                problems.push(format!("invalid target tag {tag:?}"));
            }
        }
        problems
    }

    fn marker_value(&self, name: &str) -> Option<&str> {
        Some(match name {
            "os_name" => &self.os_name,
            "sys_platform" => &self.sys_platform,
            "platform_machine" => &self.platform_machine,
            "platform_python_implementation" => &self.platform_python_implementation,
            "platform_release" => &self.platform_release,
            "platform_system" => &self.platform_system,
            "platform_version" => &self.platform_version,
            "python_version" => &self.python_version,
            "python_full_version" => &self.python_full_version,
            "implementation_name" => &self.implementation_name,
            "implementation_version" => &self.implementation_version,
            _ => return None,
        })
    }
}

/// One root request: a distribution plus the extras asked for on it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RootRequest {
    /// Distribution name (normalized during evaluation).
    pub name: String,
    /// Requested extras (normalized during evaluation).
    pub extras: Vec<String>,
}

/// One exact pinned distribution and its wheel metadata. `None` metadata
/// means unknown, which refuses completion: a pin without wheel
/// metadata cannot prove its dependencies.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelectedDistribution {
    /// Distribution name as declared (normalized during evaluation).
    pub name: String,
    /// Exact version as declared in `METADATA`.
    pub version: String,
    /// Wheel filename, when known.
    pub filename: Option<String>,
    /// Pinned artifact SHA-256 (hex), when known.
    pub sha256: Option<String>,
    /// `Metadata-Version` header, when known.
    pub metadata_version: Option<String>,
    /// `Requires-Python` specifier set, when declared.
    pub requires_python: Option<String>,
    /// `Requires-Dist` values; `None` means metadata unknown.
    pub requires_dist: Option<Vec<String>>,
    /// `Provides-Extra` values; `None` means metadata unknown.
    pub provides_extra: Option<Vec<String>>,
    /// Expanded python tags from the wheel filename.
    pub python_tags: Vec<String>,
    /// Expanded ABI tags from the wheel filename.
    pub abi_tags: Vec<String>,
    /// Expanded platform tags from the wheel filename.
    pub platform_tags: Vec<String>,
}

/// Selection-wide policy switches.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct SelectionOptions {
    /// Accept prerelease distributions even where no specifier names a
    /// prerelease (pip's `--pre`). Default refuses, per PEP 440.
    pub allow_prereleases: bool,
}

/// A reason selection cannot complete. `kind` is stable; `detail` never
/// echoes URLs or credentials from unsupported input.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct SelectionGap {
    /// Stable gap kind, e.g. `missing_dependency`.
    pub kind: String,
    /// Normalized distribution the gap belongs to (may be empty).
    pub package: String,
    /// Human-readable explanation.
    pub detail: String,
}

/// One applicable dependency edge in the proven selection.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct SelectionEdge {
    /// Dependent distribution (normalized).
    pub from: String,
    /// Dependency distribution (normalized).
    pub to: String,
    /// Requirement as declared, without its marker.
    pub requirement: String,
    /// Extras requested on the dependency.
    pub extras: Vec<String>,
    /// The selected version satisfies the specifier set.
    pub satisfied: bool,
}

/// A dependency whose marker is false for this target and the extras
/// actually selected on its parent; recorded, not dropped.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct SkippedRequirement {
    /// Dependent distribution (normalized).
    pub from: String,
    /// Dependency distribution (normalized).
    pub name: String,
    /// Stable reason, currently `marker_false`.
    pub reason: String,
}

/// A distribution in the proven selection with its selected extras.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedDistribution {
    /// Normalized name.
    pub name: String,
    /// Version as declared.
    pub version: String,
    /// PEP 440 normalized version spelling.
    pub normalized_version: String,
    /// Extras selected on this distribution (roots plus dependents).
    pub extras: Vec<String>,
    /// Wheel filename, when known.
    pub filename: Option<String>,
    /// Pinned artifact SHA-256, when known.
    pub sha256: Option<String>,
}

/// The selection accounting result. `complete` is true only when every
/// applicable dependency, extra, marker, tag and `Requires-Python`
/// check passed with no gaps.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelectionReport {
    /// Report format version.
    pub schema: u32,
    /// No gaps: the pinned set is a complete selection for the target.
    pub complete: bool,
    /// Target the selection was proven against.
    pub target: TargetEnvironment,
    /// Normalized root requests.
    pub roots: Vec<RootRequest>,
    /// Every selected distribution with its selected extras.
    pub selected: Vec<ResolvedDistribution>,
    /// Applicable dependency edges.
    pub edges: Vec<SelectionEdge>,
    /// Marker-inapplicable dependencies, for accounting transparency.
    pub skipped: Vec<SkippedRequirement>,
    /// Every reason completion is refused.
    pub gaps: Vec<SelectionGap>,
    /// Permanent scope limitations of this accounting.
    pub limitations: Vec<String>,
}

fn gap(kind: &str, package: &str, detail: impl Into<String>) -> SelectionGap {
    SelectionGap {
        kind: kind.into(),
        package: package.into(),
        detail: detail.into(),
    }
}

// ---------------------------------------------------------------------
// PEP 508 requirement parsing
// ---------------------------------------------------------------------

/// A parsed `Requires-Dist` value (PEP 508 subset). URL requirements,
/// arbitrary equality and unknown marker variables refuse.
#[derive(Debug, Clone)]
pub struct Requirement {
    /// Normalized distribution name.
    pub name: String,
    /// Normalized requested extras.
    pub extras: Vec<String>,
    /// Specifier set text as declared (may be empty).
    pub specifier_text: String,
    /// Parsed specifier set.
    pub specifiers: SpecifierSet,
    /// Environment marker, when declared.
    pub marker: Option<Marker>,
}

/// Why a requirement refused; `kind` is stable and safe to report.
#[derive(Debug, Clone)]
pub struct RequirementError {
    /// Stable error kind.
    pub kind: &'static str,
}
impl std::fmt::Display for RequirementError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.kind)
    }
}
impl std::error::Error for RequirementError {}
fn req_err(kind: &'static str) -> RequirementError {
    RequirementError { kind }
}

/// Parse one PEP 508 requirement string, bounded and fail-closed.
pub fn parse_requirement(text: &str) -> Result<Requirement, RequirementError> {
    if text.len() > MAX_REQUIREMENT_BYTES || text.chars().any(|c| c.is_control()) {
        return Err(req_err("requirement_out_of_bounds"));
    }
    let text = text.trim();
    if text.is_empty() {
        return Err(req_err("empty_requirement"));
    }
    // The head (name/extras/specifiers) contains no quotes, so the first
    // `;` starts the marker.
    let (head, marker_text) = match text.split_once(';') {
        Some((head, marker)) => (head.trim(), Some(marker.trim())),
        None => (text, None),
    };
    let name_len = head
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        .count();
    let (name, mut rest) = head.split_at(name_len);
    if !valid_name(name) {
        return Err(req_err("invalid_requirement_name"));
    }
    rest = rest.trim_start();
    let mut extras = Vec::new();
    if let Some(after) = rest.strip_prefix('[') {
        let close = after
            .find(']')
            .ok_or(req_err("invalid_requirement_extras"))?;
        for extra in after[..close].split(',') {
            let extra = extra.trim();
            if !valid_name(extra) || extras.len() >= 64 {
                return Err(req_err("invalid_requirement_extras"));
            }
            let extra = normalize_extra(extra);
            if !extras.contains(&extra) {
                extras.push(extra);
            }
        }
        rest = after[close + 1..].trim_start();
    }
    let specifier_text = if rest.is_empty() {
        String::new()
    } else if rest.starts_with('@') {
        // Direct references name a URL/path this accounting cannot
        // approve; refuse without echoing it.
        return Err(req_err("unsupported_url_requirement"));
    } else if let Some(inner) = rest.strip_prefix('(').and_then(|r| r.strip_suffix(')')) {
        inner.trim().to_owned()
    } else {
        rest.to_owned()
    };
    if specifier_text.contains(['@', '[', ']', '(', ')', ';', '"', '\'']) {
        return Err(req_err("invalid_version_specifier"));
    }
    let specifiers =
        SpecifierSet::parse(&specifier_text).map_err(|_| req_err("invalid_version_specifier"))?;
    let marker = match marker_text {
        Some(marker) => {
            if marker.is_empty() {
                return Err(req_err("invalid_environment_marker"));
            }
            Some(Marker::parse(marker)?)
        }
        None => None,
    };
    extras.sort();
    Ok(Requirement {
        name: normalize_name(name),
        extras,
        specifier_text,
        specifiers,
        marker,
    })
}

// ---------------------------------------------------------------------
// PEP 508 environment markers
// ---------------------------------------------------------------------

const MARKER_VARIABLES: &[&str] = &[
    "os_name",
    "sys_platform",
    "platform_machine",
    "platform_python_implementation",
    "platform_release",
    "platform_system",
    "platform_version",
    "python_version",
    "python_full_version",
    "implementation_name",
    "implementation_version",
    "extra",
];
const VERSION_VARIABLES: &[&str] = &[
    "python_version",
    "python_full_version",
    "implementation_version",
];

#[derive(Debug, Clone)]
enum Operand {
    Variable(String),
    Literal(String),
}
#[derive(Debug, Clone)]
enum MarkerExpr {
    Compare(Operand, String, Operand),
    And(Box<MarkerExpr>, Box<MarkerExpr>),
    Or(Box<MarkerExpr>, Box<MarkerExpr>),
    Not(Box<MarkerExpr>),
}

/// A parsed PEP 508 environment marker.
#[derive(Debug, Clone)]
pub struct Marker {
    expr: MarkerExpr,
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Word(String),
    Literal(String),
    Op(String),
    Open,
    Close,
}

fn tokenize_marker(text: &str) -> Result<Vec<Token>, RequirementError> {
    let bytes = text.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if tokens.len() >= 512 {
            return Err(req_err("environment_marker_out_of_bounds"));
        }
        match b {
            b'(' => {
                tokens.push(Token::Open);
                i += 1;
            }
            b')' => {
                tokens.push(Token::Close);
                i += 1;
            }
            b'"' | b'\'' => {
                let quote = b;
                i += 1;
                let mut value = String::new();
                loop {
                    if i >= bytes.len() {
                        return Err(req_err("invalid_environment_marker"));
                    }
                    match bytes[i] {
                        c if c == quote => {
                            i += 1;
                            break;
                        }
                        b'\\' => {
                            i += 1;
                            if i >= bytes.len() || !matches!(bytes[i], b'\\' | b'"' | b'\'') {
                                return Err(req_err("invalid_environment_marker"));
                            }
                            value.push(bytes[i] as char);
                            i += 1;
                        }
                        _ => {
                            // Copy one UTF-8 scalar.
                            let rest = &text[i..];
                            let c = rest
                                .chars()
                                .next()
                                .ok_or(req_err("invalid_environment_marker"))?;
                            if c.is_control() {
                                return Err(req_err("invalid_environment_marker"));
                            }
                            value.push(c);
                            i += c.len_utf8();
                        }
                    }
                    if value.len() > 1024 {
                        return Err(req_err("environment_marker_out_of_bounds"));
                    }
                }
                tokens.push(Token::Literal(value));
            }
            b'=' | b'!' | b'<' | b'>' | b'~' => {
                let start = i;
                while i < bytes.len() && matches!(bytes[i], b'=' | b'!' | b'<' | b'>' | b'~') {
                    i += 1;
                }
                let op = &text[start..i];
                if op == "===" {
                    return Err(req_err("unsupported_marker_operator"));
                }
                if !matches!(op, "==" | "!=" | "<=" | ">=" | "<" | ">" | "~=") {
                    return Err(req_err("unsupported_marker_operator"));
                }
                tokens.push(Token::Op(op.to_owned()));
            }
            _ if b.is_ascii_alphabetic() || b == b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                tokens.push(Token::Word(text[start..i].to_owned()));
            }
            _ => return Err(req_err("invalid_environment_marker")),
        }
    }
    Ok(tokens)
}

struct MarkerParser {
    tokens: Vec<Token>,
    pos: usize,
}
impl MarkerParser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }
    fn keyword(&mut self, word: &str) -> bool {
        if matches!(self.peek(), Some(Token::Word(w)) if w.eq_ignore_ascii_case(word)) {
            self.pos += 1;
            true
        } else {
            false
        }
    }
    fn parse_or(&mut self, depth: usize) -> Result<MarkerExpr, RequirementError> {
        let mut expr = self.parse_and(depth)?;
        while self.keyword("or") {
            let rhs = self.parse_and(depth)?;
            expr = MarkerExpr::Or(Box::new(expr), Box::new(rhs));
        }
        Ok(expr)
    }
    fn parse_and(&mut self, depth: usize) -> Result<MarkerExpr, RequirementError> {
        let mut expr = self.parse_atom(depth)?;
        while self.keyword("and") {
            let rhs = self.parse_atom(depth)?;
            expr = MarkerExpr::And(Box::new(expr), Box::new(rhs));
        }
        Ok(expr)
    }
    fn parse_atom(&mut self, depth: usize) -> Result<MarkerExpr, RequirementError> {
        if depth > 32 {
            return Err(req_err("environment_marker_out_of_bounds"));
        }
        if self.keyword("not") {
            return Ok(MarkerExpr::Not(Box::new(self.parse_atom(depth + 1)?)));
        }
        if matches!(self.peek(), Some(Token::Open)) {
            self.pos += 1;
            let expr = self.parse_or(depth + 1)?;
            if !matches!(self.peek(), Some(Token::Close)) {
                return Err(req_err("invalid_environment_marker"));
            }
            self.pos += 1;
            return Ok(expr);
        }
        let left = self.operand()?;
        let op = if self.keyword("not") {
            if !self.keyword("in") {
                return Err(req_err("invalid_environment_marker"));
            }
            "not in".to_owned()
        } else if self.keyword("in") {
            "in".to_owned()
        } else {
            match self.peek().cloned() {
                Some(Token::Op(op)) => {
                    self.pos += 1;
                    op
                }
                _ => return Err(req_err("invalid_environment_marker")),
            }
        };
        let right = self.operand()?;
        validate_comparison(&left, &op, &right)?;
        Ok(MarkerExpr::Compare(left, op, right))
    }
    fn operand(&mut self) -> Result<Operand, RequirementError> {
        match self.peek().cloned() {
            Some(Token::Literal(value)) => {
                self.pos += 1;
                Ok(Operand::Literal(value))
            }
            Some(Token::Word(word)) => {
                if !MARKER_VARIABLES.contains(&word.as_str()) {
                    return Err(req_err("unsupported_marker_variable"));
                }
                self.pos += 1;
                Ok(Operand::Variable(word))
            }
            _ => Err(req_err("invalid_environment_marker")),
        }
    }
}

fn is_version_operand(operand: &Operand) -> bool {
    matches!(operand, Operand::Variable(name) if VERSION_VARIABLES.contains(&name.as_str()))
}
fn validate_comparison(left: &Operand, op: &str, right: &Operand) -> Result<(), RequirementError> {
    let version = is_version_operand(left) || is_version_operand(right);
    if version
        && matches!(left, Operand::Variable(_))
        && matches!(right, Operand::Variable(_))
        && !(is_version_operand(left) && is_version_operand(right))
    {
        return Err(req_err("invalid_environment_marker"));
    }
    if op == "~=" && !version {
        return Err(req_err("unsupported_marker_operator"));
    }
    if version && !matches!(op, "in" | "not in") {
        // A literal compared with a version variable must itself be a
        // version (with an optional `.*` prefix suffix for equality).
        for operand in [left, right] {
            if let Operand::Literal(value) = operand {
                let value = value.strip_suffix(".*").unwrap_or(value);
                if Version::parse(value).is_err() {
                    return Err(req_err("invalid_marker_version"));
                }
            }
        }
    }
    Ok(())
}

impl Marker {
    /// Parse a PEP 508 marker; unknown variables/operators refuse.
    pub fn parse(text: &str) -> Result<Self, RequirementError> {
        if text.len() > MAX_REQUIREMENT_BYTES {
            return Err(req_err("environment_marker_out_of_bounds"));
        }
        let tokens = tokenize_marker(text)?;
        let mut parser = MarkerParser { tokens, pos: 0 };
        let expr = parser.parse_or(0)?;
        if parser.pos != parser.tokens.len() {
            return Err(req_err("invalid_environment_marker"));
        }
        Ok(Self { expr })
    }

    /// Extra names this marker positively gates on (`extra == "x"`),
    /// normalized. Used to refuse markers naming undeclared extras.
    pub fn extra_literals(&self) -> BTreeSet<String> {
        fn collect(expr: &MarkerExpr, out: &mut BTreeSet<String>) {
            match expr {
                MarkerExpr::Compare(left, op, right) if op == "==" => {
                    for (a, b) in [(left, right), (right, left)] {
                        if matches!(a, Operand::Variable(name) if name == "extra")
                            && let Operand::Literal(value) = b
                        {
                            out.insert(normalize_extra(value));
                        }
                    }
                }
                MarkerExpr::And(a, b) | MarkerExpr::Or(a, b) => {
                    collect(a, out);
                    collect(b, out);
                }
                MarkerExpr::Not(inner) => collect(inner, out),
                MarkerExpr::Compare(..) => {}
            }
        }
        let mut out = BTreeSet::new();
        collect(&self.expr, &mut out);
        out
    }

    /// Evaluate against the target with `extra` bound to one selected
    /// extra of the dependent distribution (empty when none selected).
    pub fn evaluate(&self, target: &TargetEnvironment, extra: &str) -> bool {
        eval_expr(&self.expr, target, extra)
    }
}

fn operand_value(operand: &Operand, target: &TargetEnvironment, extra: &str) -> String {
    match operand {
        Operand::Literal(value) => value.clone(),
        Operand::Variable(name) if name == "extra" => extra.to_owned(),
        Operand::Variable(name) => target.marker_value(name).unwrap_or_default().to_owned(),
    }
}

fn eval_expr(expr: &MarkerExpr, target: &TargetEnvironment, extra: &str) -> bool {
    match expr {
        MarkerExpr::And(a, b) => eval_expr(a, target, extra) && eval_expr(b, target, extra),
        MarkerExpr::Or(a, b) => eval_expr(a, target, extra) || eval_expr(b, target, extra),
        MarkerExpr::Not(inner) => !eval_expr(inner, target, extra),
        MarkerExpr::Compare(left, op, right) => {
            let mut lhs = operand_value(left, target, extra);
            let mut rhs = operand_value(right, target, extra);
            // Extra comparison is PEP 685-normalized on both sides.
            let extra_compare = [left, right]
                .iter()
                .any(|o| matches!(o, Operand::Variable(name) if name == "extra"));
            if extra_compare {
                lhs = normalize_extra(&lhs);
                rhs = normalize_extra(&rhs);
            }
            match op.as_str() {
                "in" => rhs.contains(&lhs),
                "not in" => !rhs.contains(&lhs),
                _ if is_version_operand(left) || is_version_operand(right) => {
                    compare_versions(&lhs, op, &rhs)
                }
                "==" => lhs == rhs,
                "!=" => lhs != rhs,
                "<" => lhs < rhs,
                "<=" => lhs <= rhs,
                ">" => lhs > rhs,
                ">=" => lhs >= rhs,
                // `~=` on plain strings has no PEP 508 meaning.
                _ => false,
            }
        }
    }
}

fn compare_versions(lhs: &str, op: &str, rhs: &str) -> bool {
    // Prefix equality: `python_version == "3.12.*"` (either side).
    for (value, pattern) in [(lhs, rhs), (rhs, lhs)] {
        if let Some(prefix) = pattern.strip_suffix(".*") {
            let matched =
                match (Version::parse(value), Version::parse(prefix)) {
                    (Ok(value), Ok(prefix)) => {
                        value.epoch() == prefix.epoch()
                            && prefix.release().iter().enumerate().all(|(i, want)| {
                                value.release().get(i).copied().unwrap_or(0) == *want
                            })
                    }
                    _ => false,
                };
            return match op {
                "==" => matched,
                "!=" => !matched,
                _ => false,
            };
        }
    }
    if op == "~=" {
        return match (
            Version::parse(lhs),
            SpecifierSet::parse(&format!("~={rhs}")),
        ) {
            (Ok(value), Ok(spec)) => spec.contains(&value, true),
            _ => false,
        };
    }
    match (Version::parse(lhs), Version::parse(rhs)) {
        (Ok(a), Ok(b)) => match op {
            "==" => a == b,
            "!=" => a != b,
            "<" => a < b,
            "<=" => a <= b,
            ">" => a > b,
            ">=" => a >= b,
            _ => false,
        },
        _ => false,
    }
}

// ---------------------------------------------------------------------
// Wheel tag compatibility
// ---------------------------------------------------------------------

struct PythonTag {
    implementation: String,
    major: u64,
    minor: Option<u64>,
    /// Trailing letters after the digits, e.g. `t` for free-threaded.
    suffix: String,
}
fn parse_python_tag(tag: &str) -> Option<PythonTag> {
    if !valid_tag(tag) {
        return None;
    }
    let letters = tag.bytes().take_while(u8::is_ascii_lowercase).count();
    let (implementation, rest) = tag.split_at(letters);
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    if implementation.is_empty() || digits == 0 {
        return None;
    }
    let (numbers, suffix) = rest.split_at(digits);
    if !suffix.bytes().all(|b| b.is_ascii_lowercase()) {
        return None;
    }
    let major: u64 = numbers[..1].parse().ok()?;
    let minor = if numbers.len() > 1 {
        Some(numbers[1..].parse().ok()?)
    } else {
        None
    };
    Some(PythonTag {
        implementation: implementation.to_owned(),
        major,
        minor,
        suffix: suffix.to_owned(),
    })
}

fn platform_compatible(target: &TargetEnvironment, platform: &str) -> bool {
    if platform == "any" || target.platform_tags.iter().any(|t| t == platform) {
        return true;
    }
    // manylinux / musllinux: an older glibc/musl floor for the same
    // architecture runs on a newer target floor.
    for family in ["manylinux", "musllinux"] {
        if let Some(wheel) = linux_floor(platform, family) {
            return target
                .platform_tags
                .iter()
                .filter_map(|t| linux_floor(t, family))
                .any(|floor| floor.1 == wheel.1 && floor.0 >= wheel.0);
        }
    }
    // macosx: deployment target at or below the target version, with
    // architecture agreement (universal2 covers both Apple arches).
    if let Some(wheel) = macosx_tag(platform) {
        return target
            .platform_tags
            .iter()
            .filter_map(|t| macosx_tag(t))
            .any(|floor| {
                floor.0 >= wheel.0
                    && (floor.1 == wheel.1
                        || wheel.1 == "universal2"
                            && matches!(floor.1.as_str(), "x86_64" | "arm64")
                        || floor.1 == "universal2"
                            && matches!(wheel.1.as_str(), "x86_64" | "arm64")
                        || wheel.1 == "intel"
                            && matches!(floor.1.as_str(), "x86_64" | "i386" | "universal2")
                        || wheel.1 == "universal")
            });
    }
    false
}

/// `(floor version, arch)` for `manylinux_2_17_x86_64`, legacy
/// `manylinux2014_x86_64`, `musllinux_1_1_aarch64`, …
fn linux_floor(tag: &str, family: &str) -> Option<((u64, u64), String)> {
    let rest = tag.strip_prefix(family)?;
    let (version, arch) = if let Some(rest) = rest.strip_prefix('_') {
        // _<major>_<minor>_<arch>
        let mut parts = rest.splitn(3, '_');
        let major: u64 = parts.next()?.parse().ok()?;
        let minor: u64 = parts.next()?.parse().ok()?;
        let arch = parts.next()?;
        ((major, minor), arch)
    } else {
        // Legacy manylinux1/2010/2014_<arch>.
        let (legacy, arch) = rest.split_once('_')?;
        let version = match legacy {
            "1" => (2, 5),
            "2010" => (2, 12),
            "2014" => (2, 17),
            _ => return None,
        };
        (version, arch)
    };
    if arch.is_empty() {
        return None;
    }
    Some((version, arch.to_owned()))
}
fn macosx_tag(tag: &str) -> Option<((u64, u64), String)> {
    let rest = tag.strip_prefix("macosx_")?;
    let mut parts = rest.splitn(3, '_');
    let major: u64 = parts.next()?.parse().ok()?;
    let minor: u64 = parts.next()?.parse().ok()?;
    let arch = parts.next()?;
    if arch.is_empty() {
        return None;
    }
    Some(((major, minor), arch.to_owned()))
}

/// Whether one expanded `(python, abi, platform)` wheel tag triple is
/// compatible with the target. Fail-closed subset of `packaging.tags`:
/// generic `py` tags at or below the target minor with `none` ABI,
/// exact implementation tags, `abi3` stable-ABI wheels from CPython
/// 3.2 up to the target minor, and ABIs the target explicitly lists.
/// Anything else refuses rather than guessing.
pub fn tag_compatible(
    target: &TargetEnvironment,
    python_tag: &str,
    abi_tag: &str,
    platform_tag: &str,
) -> bool {
    if !valid_tag(abi_tag) || !valid_tag(platform_tag) {
        return false;
    }
    let Some(python) = parse_python_tag(python_tag) else {
        return false;
    };
    let Ok(short) = Version::parse(&target.python_version) else {
        return false;
    };
    if short.release().len() < 2 {
        return false;
    }
    let (major, minor) = (short.release()[0], short.release()[1]);
    if python.major != major || !platform_compatible(target, platform_tag) {
        return false;
    }
    let exact_minor = python.minor == Some(minor);
    match abi_tag {
        "none" => {
            python.suffix.is_empty()
                && ((python.implementation == "py" && python.minor.is_none_or(|m| m <= minor))
                    || (python.implementation == target.implementation_tag && exact_minor))
        }
        "abi3" => {
            target.implementation_tag == "cp"
                && python.implementation == "cp"
                && python.suffix.is_empty()
                && python.minor.is_some_and(|m| (2..=minor).contains(&m))
                && major == 3
        }
        abi => {
            // An explicitly accepted ABI (exact or free-threaded) with
            // the matching implementation/version python tag.
            target.abi_tags.iter().any(|t| t == abi)
                && python.implementation == target.implementation_tag
                && exact_minor
                && (python.suffix.is_empty() || abi.ends_with(&python.suffix))
        }
    }
}

// ---------------------------------------------------------------------
// Selection evaluation
// ---------------------------------------------------------------------

struct Prepared {
    distribution: SelectedDistribution,
    name: String,
    version: Option<Version>,
    provides_extra: BTreeSet<String>,
    requirements: Vec<Result<Requirement, RequirementError>>,
}

fn request_extras(
    prepared: &BTreeMap<String, Prepared>,
    selected_extras: &mut BTreeMap<String, BTreeSet<String>>,
    name: &str,
    extras: &[String],
    gaps: &mut Vec<SelectionGap>,
    queue: &mut VecDeque<String>,
) {
    let Some(entry) = prepared.get(name) else {
        return;
    };
    for extra in extras {
        if !entry.provides_extra.contains(extra) {
            gaps.push(gap(
                "unknown_extra",
                name,
                format!("extra {extra:?} is requested but not provided"),
            ));
        }
    }
    let slot = selected_extras.entry(name.to_owned()).or_default();
    let before = slot.len();
    slot.extend(
        extras
            .iter()
            .filter(|extra| entry.provides_extra.contains(*extra))
            .cloned(),
    );
    if slot.len() != before || !queue.iter().any(|queued| queued == name) {
        queue.push_back(name.to_owned());
    }
}

/// Evaluate a pinned set against a target. Never panics and never
/// returns an error: every refusal is a gap in the report.
pub fn evaluate(
    target: &TargetEnvironment,
    roots: &[RootRequest],
    distributions: &[SelectedDistribution],
    options: SelectionOptions,
) -> SelectionReport {
    let mut gaps: Vec<SelectionGap> = Vec::new();
    let limitations = vec![
        "Selection accounting only: no index resolution, download, installation or Python execution was performed".into(),
        "A complete selection does not prove feed safety or local-analysis coverage; those scopes are assessed separately".into(),
        "Source distributions are not selectable; every distribution must carry wheel metadata".into(),
    ];
    let normalized_roots: Vec<RootRequest> = roots
        .iter()
        .map(|root| RootRequest {
            name: normalize_name(&root.name),
            extras: {
                let mut extras: Vec<String> =
                    root.extras.iter().map(|e| normalize_extra(e)).collect();
                extras.sort();
                extras.dedup();
                extras
            },
        })
        .collect();
    let finish = |gaps: Vec<SelectionGap>,
                  selected: Vec<ResolvedDistribution>,
                  edges: Vec<SelectionEdge>,
                  skipped: Vec<SkippedRequirement>| {
        let mut gaps = gaps;
        gaps.sort();
        gaps.dedup();
        SelectionReport {
            schema: 1,
            complete: gaps.is_empty(),
            target: target.clone(),
            roots: normalized_roots.clone(),
            selected,
            edges,
            skipped,
            gaps,
            limitations: limitations.clone(),
        }
    };

    for problem in target.validate() {
        gaps.push(gap("invalid_target_environment", "", problem));
    }
    if distributions.len() > MAX_DISTRIBUTIONS {
        gaps.push(gap(
            "selection_resource_limit",
            "",
            format!("more than {MAX_DISTRIBUTIONS} distributions"),
        ));
    }
    let total_requirements: usize = distributions
        .iter()
        .map(|d| d.requires_dist.as_ref().map_or(0, Vec::len))
        .sum();
    if total_requirements > MAX_REQUIREMENTS {
        gaps.push(gap(
            "selection_resource_limit",
            "",
            format!("more than {MAX_REQUIREMENTS} Requires-Dist entries"),
        ));
    }
    if roots.is_empty() {
        gaps.push(gap("no_roots", "", "selection has no root requests"));
    }
    if !gaps.is_empty() {
        return finish(gaps, vec![], vec![], vec![]);
    }

    // Prepare and validate every pinned distribution.
    let mut prepared: BTreeMap<String, Prepared> = BTreeMap::new();
    for distribution in distributions {
        let name = normalize_name(&distribution.name);
        if !valid_name(&distribution.name) {
            gaps.push(gap(
                "invalid_distribution_name",
                &name,
                "distribution name is not a valid PEP 508 name",
            ));
            continue;
        }
        if prepared.contains_key(&name) {
            gaps.push(gap(
                "duplicate_distribution",
                &name,
                "exactly one selected distribution per name is required",
            ));
            continue;
        }
        let version = match Version::parse(&distribution.version) {
            Ok(version) => Some(version),
            Err(_) => {
                gaps.push(gap(
                    "invalid_distribution_version",
                    &name,
                    format!("version {:?} is not PEP 440", distribution.version),
                ));
                None
            }
        };
        if let Some(sha256) = &distribution.sha256
            && !(sha256.len() == 64 && sha256.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            gaps.push(gap(
                "invalid_artifact_sha256",
                &name,
                "pinned SHA-256 must be 64 hex digits",
            ));
        }
        let metadata_known = distribution.requires_dist.is_some()
            && distribution.provides_extra.is_some()
            && distribution.metadata_version.is_some()
            && !distribution.python_tags.is_empty()
            && !distribution.abi_tags.is_empty()
            && !distribution.platform_tags.is_empty();
        if !metadata_known {
            gaps.push(gap(
                "missing_wheel_metadata",
                &name,
                "wheel metadata (Requires-Dist, Provides-Extra, Metadata-Version, tags) is unknown; dependencies cannot be accounted for",
            ));
        }
        // Provides-Extra validation.
        let mut provides_extra = BTreeSet::new();
        for extra in distribution.provides_extra.iter().flatten() {
            if !valid_name(extra) {
                gaps.push(gap(
                    "invalid_provides_extra",
                    &name,
                    "Provides-Extra value is not a valid extra name",
                ));
                continue;
            }
            if !provides_extra.insert(normalize_extra(extra)) {
                gaps.push(gap(
                    "duplicate_provides_extra",
                    &name,
                    format!(
                        "extra {:?} is provided more than once",
                        normalize_extra(extra)
                    ),
                ));
            }
        }
        if let Some(metadata_version) = &distribution.metadata_version {
            match Version::parse(metadata_version) {
                Ok(v) if v.release().len() >= 2 => {
                    if (v.release()[0], v.release()[1]) < (2, 1) && !provides_extra.is_empty() {
                        gaps.push(gap(
                            "metadata_version_too_old",
                            &name,
                            "Provides-Extra requires Metadata-Version 2.1 or later",
                        ));
                    }
                }
                _ => gaps.push(gap(
                    "invalid_metadata_version",
                    &name,
                    format!("Metadata-Version {metadata_version:?} is not understood"),
                )),
            }
        }
        // Requires-Python agreement with the target interpreter.
        if let Some(requires_python) = &distribution.requires_python {
            match SpecifierSet::parse(requires_python) {
                Ok(spec) => {
                    // The interpreter is a fact, not a candidate:
                    // prerelease interpreters are not excluded.
                    let full = Version::parse(&target.python_full_version);
                    if full.is_ok_and(|full| !spec.contains(&full, true)) {
                        gaps.push(gap(
                            "requires_python_unsatisfied",
                            &name,
                            format!(
                                "Requires-Python {requires_python:?} excludes target Python {}",
                                target.python_full_version
                            ),
                        ));
                    }
                }
                Err(_) => gaps.push(gap(
                    "invalid_requires_python",
                    &name,
                    "Requires-Python is not a valid PEP 440 specifier set",
                )),
            }
        }
        // Wheel tag agreement: at least one expanded triple must fit.
        if metadata_known {
            let triples = distribution.python_tags.len()
                * distribution.abi_tags.len()
                * distribution.platform_tags.len();
            if triples > 4096 {
                gaps.push(gap(
                    "selection_resource_limit",
                    &name,
                    "wheel tag set expands beyond 4096 triples",
                ));
            } else if !distribution.python_tags.iter().any(|python| {
                distribution.abi_tags.iter().any(|abi| {
                    distribution
                        .platform_tags
                        .iter()
                        .any(|platform| tag_compatible(target, python, abi, platform))
                })
            }) {
                gaps.push(gap(
                    "incompatible_wheel_tags",
                    &name,
                    format!(
                        "no wheel tag triple ({} / {} / {}) fits target {} {} on {}",
                        distribution.python_tags.join("."),
                        distribution.abi_tags.join("."),
                        distribution.platform_tags.join("."),
                        target.implementation_tag,
                        target.python_version,
                        target.platform_tags.join(", ")
                    ),
                ));
            }
        }
        // Parse every Requires-Dist once; unsupported entries are gaps
        // even if a marker might have excluded them, because the marker
        // cannot be trusted until the whole entry parses.
        let requirements: Vec<_> = distribution
            .requires_dist
            .iter()
            .flatten()
            .map(|text| parse_requirement(text))
            .collect();
        for requirement in &requirements {
            match requirement {
                Err(error) => gaps.push(gap(
                    error.kind,
                    &name,
                    "Requires-Dist entry is unsupported or malformed; refusing to drop it",
                )),
                Ok(requirement) => {
                    if let Some(marker) = &requirement.marker {
                        for extra in marker.extra_literals() {
                            if !provides_extra.contains(&extra) {
                                gaps.push(gap(
                                    "undeclared_extra_in_marker",
                                    &name,
                                    format!(
                                        "marker gates on extra {extra:?} which Provides-Extra does not declare"
                                    ),
                                ));
                            }
                        }
                    }
                }
            }
        }
        prepared.insert(
            name.clone(),
            Prepared {
                distribution: distribution.clone(),
                name,
                version,
                provides_extra,
                requirements,
            },
        );
    }

    // Roots and extras fixpoint. Cycles and self-dependencies terminate
    // because selected extras only grow and are bounded by Provides-Extra.
    let mut selected_extras: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut reachable: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    for root in &normalized_roots {
        if !valid_name(&root.name) {
            gaps.push(gap(
                "invalid_root_name",
                &root.name,
                "root name is not a valid PEP 508 name",
            ));
            continue;
        }
        if !prepared.contains_key(&root.name) {
            gaps.push(gap(
                "missing_root",
                &root.name,
                "root distribution is not in the pinned set",
            ));
            continue;
        }
        reachable.insert(root.name.clone());
        selected_extras.entry(root.name.clone()).or_default();
        queue.push_back(root.name.clone());
        request_extras(
            &prepared,
            &mut selected_extras,
            &root.name,
            &root.extras,
            &mut gaps,
            &mut queue,
        );
    }

    let mut edges: BTreeSet<SelectionEdge> = BTreeSet::new();
    let mut skipped: BTreeSet<SkippedRequirement> = BTreeSet::new();
    let mut processed: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    while let Some(name) = queue.pop_front() {
        let extras_now = selected_extras.get(&name).cloned().unwrap_or_default();
        if processed.get(&name) == Some(&extras_now) {
            continue;
        }
        processed.insert(name.clone(), extras_now.clone());
        let Some(entry) = prepared.get(&name) else {
            continue;
        };
        // Marker `extra` binds to each selected extra of the parent, or
        // to the empty extra when none is selected.
        let extra_values: Vec<String> = if extras_now.is_empty() {
            vec![String::new()]
        } else {
            extras_now.iter().cloned().collect()
        };
        let requirements: Vec<Requirement> = entry
            .requirements
            .iter()
            .filter_map(|r| r.as_ref().ok().cloned())
            .collect();
        for requirement in requirements {
            let applicable = requirement.marker.as_ref().is_none_or(|marker| {
                extra_values
                    .iter()
                    .any(|extra| marker.evaluate(target, extra))
            });
            if !applicable {
                skipped.insert(SkippedRequirement {
                    from: name.clone(),
                    name: requirement.name.clone(),
                    reason: "marker_false".into(),
                });
                continue;
            }
            let requirement_text = format!(
                "{}{}{}",
                requirement.name,
                if requirement.extras.is_empty() {
                    String::new()
                } else {
                    format!("[{}]", requirement.extras.join(","))
                },
                requirement.specifier_text
            );
            let Some(dependency) = prepared.get(&requirement.name) else {
                gaps.push(gap(
                    "missing_dependency",
                    &name,
                    format!("requires {requirement_text}, which is not in the pinned set"),
                ));
                continue;
            };
            reachable.insert(requirement.name.clone());
            let satisfied = dependency.version.as_ref().is_some_and(|version| {
                requirement
                    .specifiers
                    .contains(version, options.allow_prereleases)
            });
            if !satisfied && dependency.version.is_some() {
                let prerelease_refusal = dependency
                    .version
                    .as_ref()
                    .is_some_and(|v| v.is_prerelease())
                    && !options.allow_prereleases
                    && !requirement.specifiers.mentions_prerelease();
                gaps.push(gap(
                    if prerelease_refusal {
                        "prerelease_not_allowed"
                    } else {
                        "version_conflict"
                    },
                    &name,
                    format!(
                        "requires {requirement_text}, but the pinned set selects {} {}",
                        requirement.name, dependency.distribution.version
                    ),
                ));
            }
            edges.insert(SelectionEdge {
                from: name.clone(),
                to: requirement.name.clone(),
                requirement: requirement_text,
                extras: requirement.extras.clone(),
                satisfied,
            });
            selected_extras.entry(requirement.name.clone()).or_default();
            if !queue.contains(&requirement.name) {
                queue.push_back(requirement.name.clone());
            }
            request_extras(
                &prepared,
                &mut selected_extras,
                &requirement.name,
                &requirement.extras,
                &mut gaps,
                &mut queue,
            );
        }
    }

    for name in prepared.keys() {
        if !reachable.contains(name) {
            gaps.push(gap(
                "extra_distribution",
                name,
                "pinned distribution is not reachable from the roots for this target and selected extras",
            ));
        }
    }

    let selected = prepared
        .values()
        .map(|entry| ResolvedDistribution {
            name: entry.name.clone(),
            version: entry.distribution.version.clone(),
            normalized_version: entry
                .version
                .as_ref()
                .map_or_else(String::new, Version::normalized),
            extras: selected_extras
                .get(&entry.name)
                .map(|extras| extras.iter().cloned().collect())
                .unwrap_or_default(),
            filename: entry.distribution.filename.clone(),
            sha256: entry.distribution.sha256.clone(),
        })
        .collect();
    finish(
        gaps,
        selected,
        edges.into_iter().collect(),
        skipped.into_iter().collect(),
    )
}
