//! PEP 440 version and specifier semantics for dependency *selection*.
//!
//! This is deliberately separate from [`crate::pypi`], which reproduces the
//! pinned Go feed client's matching behaviour (including its documented
//! quirks) for verdict parity under ADR-004. Selection asks a different
//! question — does this exact pinned distribution satisfy that
//! `Requires-Dist` / `Requires-Python` specifier for this target
//! interpreter — and pip, uv and poetry all answer it with PEP 440, so
//! selection uses PEP 440 here. Nothing in this module feeds a verdict.
//!
//! Parsing is bounded and strict: oversized or malformed input is an
//! error, never a guessed ordering. Arbitrary equality (`===`) is refused
//! rather than interpreted.
use anyhow::{Result, ensure};
use std::cmp::Ordering;

/// Maximum version string length accepted for selection.
pub const MAX_VERSION_BYTES: usize = 256;
/// Maximum release components in a selection version.
pub const MAX_RELEASE_COMPONENTS: usize = 32;
/// Maximum specifier terms in one specifier set.
pub const MAX_SPECIFIER_TERMS: usize = 128;

/// A parsed PEP 440 version. Ordering is PEP 440 ordering; `1.0` and
/// `1.0.0` compare equal, as do `1.0a1` and `1.0-alpha1`.
#[derive(Debug, Clone, Eq)]
pub struct Version {
    epoch: u64,
    release: Vec<u64>,
    /// (rank, number): a=0, b=1, rc=2.
    pre: Option<(u8, u64)>,
    post: Option<u64>,
    dev: Option<u64>,
    /// Normalized local segments (lowercase, `.` separated); numeric
    /// segments keep their numeric value for ordering.
    local: Option<Vec<LocalSegment>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LocalSegment {
    Numeric(u64),
    Alpha(String),
}

fn digits(s: &str) -> (&str, &str) {
    let n = s.bytes().take_while(u8::is_ascii_digit).count();
    (&s[..n], &s[n..])
}

fn number(s: &str, what: &str) -> Result<u64> {
    ensure!(s.len() <= 18, "PEP 440 {what} number out of range");
    s.parse::<u64>()
        .map_err(|_| anyhow::anyhow!("PEP 440 {what} number out of range"))
}

/// Strip one optional `-`, `_` or `.` separator, as PEP 440 allows between
/// a release segment and a pre/post/dev label.
fn separator(s: &str) -> &str {
    s.strip_prefix(['-', '_', '.']).unwrap_or(s)
}

impl Version {
    /// Parse a strict PEP 440 version. A leading `v` is accepted, as in
    /// the specification grammar; surrounding whitespace is not.
    pub fn parse(raw: &str) -> Result<Self> {
        ensure!(
            !raw.is_empty() && raw.len() <= MAX_VERSION_BYTES,
            "PEP 440 version length out of bounds"
        );
        ensure!(
            raw.bytes().all(|b| (33..127).contains(&b)),
            "PEP 440 version contains whitespace or non-ASCII"
        );
        let mut s = raw.strip_prefix(['v', 'V']).unwrap_or(raw);
        let mut epoch = 0u64;
        if let Some((head, tail)) = s.split_once('!') {
            ensure!(
                !head.is_empty() && head.bytes().all(|b| b.is_ascii_digit()),
                "invalid PEP 440 epoch"
            );
            epoch = number(head, "epoch")?;
            s = tail;
        }
        let mut release = Vec::new();
        loop {
            let (num, tail) = digits(s);
            ensure!(!num.is_empty(), "PEP 440 version has no release segment");
            ensure!(
                release.len() < MAX_RELEASE_COMPONENTS,
                "PEP 440 release component limit exceeded"
            );
            release.push(number(num, "release")?);
            s = tail;
            // A `.` continues the release only when digits follow; a `.`
            // before a label is that label's separator (`1.0.a1`).
            if let Some(tail) = s.strip_prefix('.')
                && tail.bytes().next().is_some_and(|b| b.is_ascii_digit())
            {
                s = tail;
                continue;
            }
            break;
        }
        // Pre-release label.
        let mut pre = None;
        {
            let tail = separator(s);
            // Longest labels first so `preview`/`pre` win over prefixes.
            for (label, rank) in [
                ("preview", 2u8),
                ("alpha", 0),
                ("beta", 1),
                ("pre", 2),
                ("rc", 2),
                ("a", 0),
                ("b", 1),
                ("c", 2),
            ] {
                if tail
                    .get(..label.len())
                    .is_some_and(|p| p.eq_ignore_ascii_case(label))
                {
                    let rest = separator(&tail[label.len()..]);
                    let (num, tail) = digits(rest);
                    let value = if num.is_empty() {
                        0
                    } else {
                        number(num, "pre-release")?
                    };
                    pre = Some((rank, value));
                    s = tail;
                    break;
                }
            }
        }
        // Post-release: `-N` or a post/rev/r label.
        let mut post = None;
        if let Some(tail) = s.strip_prefix('-')
            && tail.bytes().next().is_some_and(|b| b.is_ascii_digit())
        {
            let (num, tail) = digits(tail);
            post = Some(number(num, "post-release")?);
            s = tail;
        } else {
            let tail = separator(s);
            for label in ["post", "rev", "r"] {
                if tail
                    .get(..label.len())
                    .is_some_and(|p| p.eq_ignore_ascii_case(label))
                {
                    let rest = separator(&tail[label.len()..]);
                    let (num, tail) = digits(rest);
                    let value = if num.is_empty() {
                        0
                    } else {
                        number(num, "post-release")?
                    };
                    post = Some(value);
                    s = tail;
                    break;
                }
            }
        }
        // Dev-release.
        let mut dev = None;
        {
            let tail = separator(s);
            if tail.get(..3).is_some_and(|p| p.eq_ignore_ascii_case("dev")) {
                let rest = separator(&tail[3..]);
                let (num, tail) = digits(rest);
                let value = if num.is_empty() {
                    0
                } else {
                    number(num, "dev-release")?
                };
                dev = Some(value);
                s = tail;
            }
        }
        // Local version.
        let mut local = None;
        if let Some(tail) = s.strip_prefix('+') {
            ensure!(!tail.is_empty(), "empty PEP 440 local version");
            let mut segments = Vec::new();
            for segment in tail.split(['.', '-', '_']) {
                ensure!(
                    !segment.is_empty() && segment.bytes().all(|b| b.is_ascii_alphanumeric()),
                    "invalid PEP 440 local version segment"
                );
                ensure!(segments.len() < 32, "PEP 440 local segment limit exceeded");
                if segment.bytes().all(|b| b.is_ascii_digit()) {
                    segments.push(LocalSegment::Numeric(number(segment, "local")?));
                } else {
                    segments.push(LocalSegment::Alpha(segment.to_ascii_lowercase()));
                }
            }
            local = Some(segments);
            s = "";
        }
        ensure!(s.is_empty(), "unsupported or malformed PEP 440 version");
        Ok(Self {
            epoch,
            release,
            pre,
            post,
            dev,
            local,
        })
    }

    /// Epoch (`0` when absent).
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
    /// Release segments as written, without zero padding.
    pub fn release(&self) -> &[u64] {
        &self.release
    }
    /// Pre- or dev-release versions are prereleases under PEP 440.
    pub fn is_prerelease(&self) -> bool {
        self.pre.is_some() || self.dev.is_some()
    }
    /// Whether this version carries a post-release segment.
    pub fn is_postrelease(&self) -> bool {
        self.post.is_some()
    }
    /// Whether this version carries a local segment.
    pub fn is_local(&self) -> bool {
        self.local.is_some()
    }
    /// The public version: this version without any local segment.
    pub fn public(&self) -> Self {
        Self {
            local: None,
            ..self.clone()
        }
    }
    /// Normalized spelling, e.g. `1!2.0rc1.post3.dev4+abc.1`.
    pub fn normalized(&self) -> String {
        let mut out = String::new();
        if self.epoch != 0 {
            out.push_str(&format!("{}!", self.epoch));
        }
        out.push_str(
            &self
                .release
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join("."),
        );
        if let Some((rank, num)) = self.pre {
            out.push_str(&format!("{}{num}", ["a", "b", "rc"][rank as usize]));
        }
        if let Some(post) = self.post {
            out.push_str(&format!(".post{post}"));
        }
        if let Some(dev) = self.dev {
            out.push_str(&format!(".dev{dev}"));
        }
        if let Some(local) = &self.local {
            out.push('+');
            out.push_str(
                &local
                    .iter()
                    .map(|segment| match segment {
                        LocalSegment::Numeric(n) => n.to_string(),
                        LocalSegment::Alpha(a) => a.clone(),
                    })
                    .collect::<Vec<_>>()
                    .join("."),
            );
        }
        out
    }

    fn cmp_release(&self, other: &Self) -> Ordering {
        for i in 0..self.release.len().max(other.release.len()) {
            let order = self
                .release
                .get(i)
                .copied()
                .unwrap_or(0)
                .cmp(&other.release.get(i).copied().unwrap_or(0));
            if order != Ordering::Equal {
                return order;
            }
        }
        Ordering::Equal
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        // PEP 440 ordering key: epoch, release (zero-padded), then
        // pre/post/dev where a bare .devN sorts before every pre-release,
        // a final release after its pre-releases, and post after final.
        #[derive(PartialEq, Eq, PartialOrd, Ord)]
        enum PreKey {
            DevOnly,
            Release(u8, u64),
            Final,
        }
        let pre_key = |v: &Self| match v.pre {
            Some((rank, num)) => PreKey::Release(rank, num),
            None if v.post.is_none() && v.dev.is_some() => PreKey::DevOnly,
            None => PreKey::Final,
        };
        self.epoch
            .cmp(&other.epoch)
            .then_with(|| self.cmp_release(other))
            .then_with(|| pre_key(self).cmp(&pre_key(other)))
            .then_with(|| {
                // No post segment sorts before any post segment.
                match (self.post, other.post) {
                    (None, None) => Ordering::Equal,
                    (None, Some(_)) => Ordering::Less,
                    (Some(_), None) => Ordering::Greater,
                    (Some(a), Some(b)) => a.cmp(&b),
                }
            })
            .then_with(|| {
                // A dev segment sorts before the same version without one.
                match (self.dev, other.dev) {
                    (None, None) => Ordering::Equal,
                    (None, Some(_)) => Ordering::Greater,
                    (Some(_), None) => Ordering::Less,
                    (Some(a), Some(b)) => a.cmp(&b),
                }
            })
            .then_with(|| match (&self.local, &other.local) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Less,
                (Some(_), None) => Ordering::Greater,
                (Some(a), Some(b)) => {
                    for (x, y) in a.iter().zip(b.iter()) {
                        let order = match (x, y) {
                            (LocalSegment::Numeric(m), LocalSegment::Numeric(n)) => m.cmp(n),
                            // Alphanumeric segments sort before numeric ones.
                            (LocalSegment::Alpha(_), LocalSegment::Numeric(_)) => Ordering::Less,
                            (LocalSegment::Numeric(_), LocalSegment::Alpha(_)) => Ordering::Greater,
                            (LocalSegment::Alpha(m), LocalSegment::Alpha(n)) => m.cmp(n),
                        };
                        if order != Ordering::Equal {
                            return order;
                        }
                    }
                    a.len().cmp(&b.len())
                }
            })
    }
}
impl PartialEq for Version {
    /// PEP 440 equality is ordering equality: `1.0` equals `1.0.0`.
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Whether two version spellings denote the same PEP 440 version
/// (`1.0` ≡ `1.0.0`, `1.0a1` ≡ `1.0-alpha1`); unparseable input is an
/// error, not a non-match.
pub fn equivalent(a: &str, b: &str) -> Result<bool> {
    Ok(Version::parse(a)? == Version::parse(b)?)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Compatible,
    Equal,
    NotEqual,
    LessEqual,
    GreaterEqual,
    Less,
    Greater,
}

#[derive(Debug, Clone)]
struct Specifier {
    op: Op,
    version: Version,
    /// `==V.*` / `!=V.*` prefix matching.
    prefix: bool,
}

impl Specifier {
    fn parse(term: &str) -> Result<Self> {
        let term = term.trim();
        ensure!(!term.is_empty(), "empty PEP 440 specifier term");
        ensure!(
            !term.starts_with("==="),
            "arbitrary equality (===) is not supported for selection"
        );
        let (op, rest) = [
            ("~=", Op::Compatible),
            ("==", Op::Equal),
            ("!=", Op::NotEqual),
            ("<=", Op::LessEqual),
            (">=", Op::GreaterEqual),
            ("<", Op::Less),
            (">", Op::Greater),
        ]
        .into_iter()
        .find_map(|(text, op)| term.strip_prefix(text).map(|rest| (op, rest)))
        .ok_or_else(|| anyhow::anyhow!("unsupported PEP 440 specifier operator"))?;
        let rest = rest.trim();
        let (version_text, prefix) = match rest.strip_suffix(".*") {
            Some(head) => {
                ensure!(
                    matches!(op, Op::Equal | Op::NotEqual),
                    "PEP 440 prefix matching requires == or !="
                );
                (head, true)
            }
            None => (rest, false),
        };
        ensure!(
            !version_text.contains('*'),
            "unsupported PEP 440 wildcard placement"
        );
        let version = Version::parse(version_text)?;
        if prefix {
            ensure!(
                !version.is_prerelease() && !version.is_postrelease() && !version.is_local(),
                "PEP 440 prefix matching requires a plain release version"
            );
        }
        if op == Op::Compatible {
            ensure!(
                version.release.len() >= 2,
                "PEP 440 compatible release (~=) requires at least two release components"
            );
            ensure!(
                !version.is_local(),
                "PEP 440 compatible release (~=) must not carry a local segment"
            );
        }
        if matches!(
            op,
            Op::Less | Op::Greater | Op::LessEqual | Op::GreaterEqual
        ) {
            ensure!(
                !version.is_local(),
                "PEP 440 ordered comparisons must not carry a local segment"
            );
        }
        Ok(Self {
            op,
            version,
            prefix,
        })
    }

    fn matches(&self, candidate: &Version) -> bool {
        let public = candidate.public();
        match self.op {
            Op::Equal => self.equal(candidate, &public),
            Op::NotEqual => !self.equal(candidate, &public),
            Op::LessEqual => public <= self.version,
            Op::GreaterEqual => public >= self.version,
            Op::Less => {
                // `<V` excludes pre-releases of V itself unless V is one.
                public < self.version
                    && (self.version.is_prerelease()
                        || !candidate.is_prerelease()
                        || public.cmp_release(&self.version) != Ordering::Equal
                        || public.epoch != self.version.epoch)
            }
            Op::Greater => {
                // `>V` excludes post-releases of V itself unless V is one.
                public > self.version
                    && (self.version.is_postrelease()
                        || !candidate.is_postrelease()
                        || public.cmp_release(&self.version) != Ordering::Equal
                        || public.epoch != self.version.epoch)
            }
            Op::Compatible => {
                // `~=V` is `>=V` plus `==prefix.*` over all but the last
                // release component.
                if public < self.version || public.epoch != self.version.epoch {
                    return false;
                }
                let prefix = &self.version.release[..self.version.release.len() - 1];
                release_prefix(&public, prefix)
            }
        }
    }

    fn equal(&self, candidate: &Version, public: &Version) -> bool {
        if self.prefix {
            return public.epoch == self.version.epoch
                && release_prefix(public, &self.version.release);
        }
        // A specifier without a local segment ignores the candidate's.
        if self.version.is_local() {
            candidate == &self.version
        } else {
            public == &self.version
        }
    }
}

fn release_prefix(candidate: &Version, prefix: &[u64]) -> bool {
    prefix
        .iter()
        .enumerate()
        .all(|(i, want)| candidate.release.get(i).copied().unwrap_or(0) == *want)
}

/// A comma-separated PEP 440 specifier set; every term must hold.
#[derive(Debug, Clone, Default)]
pub struct SpecifierSet {
    terms: Vec<Specifier>,
}

impl SpecifierSet {
    /// Parse a specifier set. The empty set matches every version
    /// (subject to the prerelease rule in [`Self::contains`]).
    pub fn parse(text: &str) -> Result<Self> {
        ensure!(
            text.len() <= 8192,
            "PEP 440 specifier set byte limit exceeded"
        );
        let text = text.trim();
        if text.is_empty() {
            return Ok(Self::default());
        }
        let mut terms = Vec::new();
        for term in text.split(',') {
            ensure!(
                terms.len() < MAX_SPECIFIER_TERMS,
                "PEP 440 specifier term limit exceeded"
            );
            terms.push(Specifier::parse(term)?);
        }
        Ok(Self { terms })
    }

    /// Whether any term names a pre/dev version, which under PEP 440
    /// opts the set into accepting prereleases.
    pub fn mentions_prerelease(&self) -> bool {
        self.terms.iter().any(|t| t.version.is_prerelease())
    }
    /// Whether the set has no terms.
    pub fn is_empty(&self) -> bool {
        self.terms.is_empty()
    }

    /// PEP 440 containment for an already-selected candidate.
    ///
    /// A prerelease candidate is refused unless `allow_prereleases` is
    /// set or some term names a prerelease version: selection must not
    /// silently accept a prerelease that no specifier asked for. Callers
    /// checking a given interpreter (`Requires-Python`) pass
    /// `allow_prereleases = true`, because the interpreter is a fact,
    /// not a candidate being chosen.
    pub fn contains(&self, candidate: &Version, allow_prereleases: bool) -> bool {
        if candidate.is_prerelease() && !allow_prereleases && !self.mentions_prerelease() {
            return false;
        }
        self.terms.iter().all(|term| term.matches(candidate))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap()
    }
    fn contains(spec: &str, candidate: &str) -> bool {
        SpecifierSet::parse(spec)
            .unwrap()
            .contains(&v(candidate), false)
    }

    #[test]
    fn pep440_ordering_chain() {
        // The ordering example from PEP 440 itself.
        let chain = [
            "1.0.dev456",
            "1.0a1",
            "1.0a2.dev456",
            "1.0a12.dev456",
            "1.0a12",
            "1.0b1.dev456",
            "1.0b2",
            "1.0b2.post345.dev456",
            "1.0b2.post345",
            "1.0rc1.dev456",
            "1.0rc1",
            "1.0",
            "1.0+abc.5",
            "1.0+abc.7",
            "1.0+5",
            "1.0.post456.dev34",
            "1.0.post456",
            "1.1.dev1",
        ];
        for pair in chain.windows(2) {
            assert!(v(pair[0]) < v(pair[1]), "{} < {}", pair[0], pair[1]);
        }
        assert!(v("1!1.0") > v("2.0"));
        assert_eq!(v("1.0"), v("1.0.0"));
        assert_eq!(v("1.0a1"), v("1.0-alpha1"));
        assert_eq!(v("v1.0"), v("1.0"));
        assert_eq!(v("1.0-1"), v("1.0.post1"));
        assert!(v("1.0+abc") < v("1.0+1"));
        assert!(v("1.0+abc.1") > v("1.0+abc"));
    }

    #[test]
    fn malformed_versions_refuse() {
        for bad in [
            "",
            " ",
            "1..0",
            "1.0-",
            "a1",
            "1.0+",
            "1.0++1",
            "1!x",
            "1.0*",
            "1.0 ",
            " 1.0",
            "1.0.0-",
            "epoch!1",
            "1.0a1b2",
            "1.0+abc..1",
        ] {
            assert!(Version::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn specifier_semantics() {
        assert!(contains(">=2.7,!=3.0.*,!=3.1.*,!=3.2.*", "3.11"));
        assert!(!contains(">=2.7,!=3.0.*", "3.0.5"));
        assert!(contains("~=1.4.5", "1.4.9"));
        assert!(!contains("~=1.4.5", "1.5"));
        assert!(contains("~=2.2", "2.9"));
        assert!(!contains("~=2.2", "3.0"));
        assert!(contains("==1.1.*", "1.1.2"));
        assert!(!contains("==1.1.*", "1.2"));
        assert!(contains("==1.0", "1.0.0"));
        assert!(contains("==1.0", "1.0+local"));
        assert!(!contains("==1.0+local", "1.0"));
        assert!(contains("==1.0+local", "1.0+LOCAL"));
        assert!(contains("<2", "1.9"));
        assert!(!contains("<2", "2.0a1"));
        assert!(contains("<2.0a2", "2.0a1"));
        assert!(!contains(">1.7", "1.7.post1"));
        assert!(contains(">1.7.post1", "1.7.post2"));
        assert!(contains(">=1.0", "1.0+local"));
        assert!(contains("", "1.0"));
        // Prerelease rule.
        assert!(!contains(">=1.0", "2.0a1"));
        assert!(contains(">=1.0a1", "2.0a1"));
        assert!(contains("==2.0a1", "2.0a1"));
        assert!(!contains("", "2.0a1"));
        assert!(
            SpecifierSet::parse(">=1.0")
                .unwrap()
                .contains(&v("2.0a1"), true)
        );
    }

    #[test]
    fn malformed_specifiers_refuse() {
        for bad in [
            "===1.0",
            "=>1.0",
            ">=1.0,",
            ",>=1.0",
            ">=*",
            "~=1",
            "<1.0+local",
            "==1.0a1.*",
            "1.0",
        ] {
            assert!(SpecifierSet::parse(bad).is_err(), "{bad:?}");
        }
    }
}
