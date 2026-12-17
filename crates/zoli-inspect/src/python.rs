//! Bounded lexical Python flow checks. No Python runtime, import or build
//! backend is involved; this is deliberately narrower than an AST analysis
//! and the report limitations say so. String/comment contents cannot create
//! call sites: literals are replaced by placeholders before scanning.
use crate::{Finding, Report};
use std::collections::HashMap;

#[derive(Clone, Default)]
struct Flow {
    secret: bool,
    remote: bool,
    decoded: bool,
    steps: Vec<String>,
}
impl Flow {
    fn merge(&mut self, other: &Self) {
        self.secret |= other.secret;
        self.remote |= other.remote;
        self.decoded |= other.decoded;
        for s in &other.steps {
            if self.steps.len() < 8 && !self.steps.contains(s) {
                self.steps.push(s.clone());
            }
        }
    }
    fn any(&self) -> bool {
        self.secret || self.remote || self.decoded
    }
}

fn secret_env(value: &str) -> bool {
    let upper = value.to_ascii_uppercase();
    [
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "PRIVATE_KEY",
        "ACCESS_KEY",
        "CREDENTIAL",
        "API_KEY",
    ]
    .iter()
    .any(|p| upper.contains(p))
}
fn sensitive_path(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    [
        ".npmrc",
        ".pypirc",
        ".netrc",
        ".ssh/",
        "id_rsa",
        "id_ed25519",
        ".aws/credentials",
        ".aws/",
        "application_default_credentials.json",
        ".config/gcloud/",
        ".docker/config.json",
        ".kube/config",
    ]
    .iter()
    .any(|p| lower.contains(p))
}

/// Replace comments and string literals. Returns placeholder code plus the
/// literal table (`§N§` in code refers to entry N). Newlines are preserved
/// so line numbers stay exact. `Err(())` means unterminated string/comment
/// structure we refuse to guess about.
fn mask(source: &str) -> Result<(String, Vec<String>), ()> {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut literals: Vec<String> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // String prefix letters immediately before a quote.
        let prefix_start = i;
        let mut j = i;
        while j < bytes.len()
            && matches!(
                bytes[j],
                b'r' | b'R' | b'b' | b'B' | b'f' | b'F' | b'u' | b'U'
            )
            && j - i < 3
        {
            j += 1;
        }
        let has_prefix = j > i
            && j < bytes.len()
            && (bytes[j] == b'\'' || bytes[j] == b'"')
            // Prefix must not be the tail of an identifier.
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'));
        if b == b'\'' || b == b'"' || has_prefix {
            let quote_at = if has_prefix { j } else { i };
            let quote = bytes[quote_at];
            let prefix = &source[prefix_start..quote_at];
            let raw = prefix.to_ascii_lowercase().contains('r');
            let fstring = prefix.to_ascii_lowercase().contains('f');
            let triple = bytes[quote_at..].starts_with(&[quote, quote, quote]);
            let mut k = quote_at + if triple { 3 } else { 1 };
            let mut value = String::new();
            let mut embedded: Vec<String> = Vec::new();
            let mut closed = false;
            while k < bytes.len() {
                if !raw && bytes[k] == b'\\' && k + 1 < bytes.len() {
                    // Keep the escaped character's identity for path/env
                    // matching; exact escape semantics are not needed.
                    let next = bytes[k + 1];
                    if next == b'\n' {
                        value.push('\n');
                    } else if next.is_ascii() {
                        value.push(next as char);
                    }
                    k += 2;
                    continue;
                }
                if triple && bytes[k..].starts_with(&[quote, quote, quote]) {
                    k += 3;
                    closed = true;
                    break;
                }
                if !triple && bytes[k] == quote {
                    k += 1;
                    closed = true;
                    break;
                }
                if !triple && bytes[k] == b'\n' {
                    return Err(());
                }
                if fstring && bytes[k] == b'{' {
                    if bytes.get(k + 1) == Some(&b'{') {
                        value.push('{');
                        k += 2;
                        continue;
                    }
                    // Capture the embedded expression as code identifiers.
                    let mut depth = 1usize;
                    let start = k + 1;
                    k += 1;
                    while k < bytes.len() && depth > 0 {
                        match bytes[k] {
                            b'{' => depth += 1,
                            b'}' => depth -= 1,
                            b'\n' if !triple => return Err(()),
                            _ => {}
                        }
                        if depth > 0 {
                            k += 1;
                        }
                    }
                    if depth != 0 {
                        return Err(());
                    }
                    embedded.push(source[start..k].to_owned());
                    k += 1; // closing brace
                    continue;
                }
                // Copy one UTF-8 character.
                let ch_len = utf8_len(bytes[k]);
                let end = (k + ch_len).min(bytes.len());
                value.push_str(&source[k..end]);
                k = end;
            }
            if !closed {
                return Err(());
            }
            let newlines = source[prefix_start..k].matches('\n').count();
            let index = literals.len();
            literals.push(value);
            out.push_str(&format!("§{index}§"));
            for expr in embedded {
                // Embedded f-string expressions are real code; keep their
                // identifiers visible to taint propagation. Nested string
                // literals inside them were not masked, so strip quotes'
                // contents conservatively by keeping only identifier chars.
                out.push('+');
                out.push_str(
                    &expr
                        .chars()
                        .map(|c| {
                            if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '(' | ')' | ',')
                            {
                                c
                            } else {
                                ' '
                            }
                        })
                        .collect::<String>(),
                );
            }
            for _ in 0..newlines {
                out.push('\n');
            }
            i = k;
            continue;
        }
        let ch_len = utf8_len(b);
        let end = (i + ch_len).min(bytes.len());
        out.push_str(&source[i..end]);
        i = end;
    }
    Ok((out, literals))
}
fn utf8_len(first: u8) -> usize {
    match first {
        0..=0x7f => 1,
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        _ => 4,
    }
}

/// Join physical lines into logical lines by bracket depth and backslash
/// continuation, keeping the first physical line number.
fn logical_lines(masked: &str) -> Result<Vec<(usize, String)>, ()> {
    let mut result = Vec::new();
    let mut current = String::new();
    let mut start = 1usize;
    let mut depth = 0i64;
    for (index, line) in masked.lines().enumerate() {
        if current.is_empty() {
            start = index + 1;
        }
        let trimmed = line.trim_end();
        let continuation = trimmed.ends_with('\\');
        let piece = if continuation {
            &trimmed[..trimmed.len() - 1]
        } else {
            line
        };
        for c in piece.chars() {
            match c {
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => depth -= 1,
                _ => {}
            }
            if depth < 0 {
                return Err(());
            }
        }
        if !current.is_empty() {
            current.push(' ');
        }
        current.push_str(piece.trim());
        if depth == 0 && !continuation {
            if !current.trim().is_empty() {
                result.push((start, std::mem::take(&mut current)));
            } else {
                current.clear();
            }
        }
    }
    if depth != 0 || !current.trim().is_empty() {
        return Err(());
    }
    Ok(result)
}

fn identifiers(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for c in text.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            current.push(c);
        } else {
            if !current.is_empty() {
                out.push(std::mem::take(&mut current));
            }
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

/// Calls in a logical line: (callee dotted path, argument text).
fn calls(line: &str) -> Vec<(String, String)> {
    let bytes = line.as_bytes();
    let mut result = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
            {
                i += 1;
            }
            let callee = line[start..i].trim_end_matches('.').to_owned();
            let mut j = i;
            while j < bytes.len() && bytes[j] == b' ' {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'(' && !callee.is_empty() {
                // Balanced argument text.
                let mut depth = 0i64;
                let mut k = j;
                while k < bytes.len() {
                    match bytes[k] {
                        b'(' | b'[' | b'{' => depth += 1,
                        b')' | b']' | b'}' => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                    k += 1;
                }
                let args = if k < bytes.len() {
                    line[j + 1..k].to_owned()
                } else {
                    line[j + 1..].to_owned()
                };
                result.push((callee, args));
            }
            continue;
        }
        i += 1;
    }
    result
}

fn literal_at<'a>(text: &str, literals: &'a [String]) -> Option<&'a str> {
    let start = text.find('§')?;
    let rest = &text[start + '§'.len_utf8()..];
    let end = rest.find('§')?;
    let index: usize = rest[..end].parse().ok()?;
    literals.get(index).map(String::as_str)
}
fn literals_in<'a>(text: &str, literals: &'a [String]) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(value) = literal_at(rest, literals) {
        out.push(value);
        let Some(pos) = rest.find('§') else { break };
        let after = &rest[pos + '§'.len_utf8()..];
        let Some(end) = after.find('§') else { break };
        rest = &after[end + '§'.len_utf8()..];
    }
    out
}

/// Concatenated string literals (`'API_' + 'TOKEN'`) joined, so splitting
/// a credential name across literals cannot hide it. Only placeholders
/// separated by `+`/parentheses/space join; other literals stay separate.
fn joined_literals(text: &str, literals: &[String]) -> Option<String> {
    let mut joined = String::new();
    let mut rest = text;
    let mut found = false;
    while let Some(pos) = rest.find('§') {
        let between = &rest[..pos];
        if found
            && !between
                .chars()
                .all(|c| matches!(c, '+' | '(' | ')' | ' ' | '\t'))
        {
            break;
        }
        let after = &rest[pos + '§'.len_utf8()..];
        let Some(end) = after.find('§') else { break };
        let Ok(index) = after[..end].parse::<usize>() else {
            break;
        };
        let Some(value) = literals.get(index) else {
            break;
        };
        joined.push_str(value);
        found = true;
        rest = &after[end + '§'.len_utf8()..];
    }
    found.then_some(joined)
}
fn download_exec_literal(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    let fetch = lower.contains("curl") || lower.contains("wget");
    let pipe_exec = ["| sh", "|sh", "| bash", "|bash", "| python", "|python"]
        .iter()
        .any(|p| lower.contains(p));
    (fetch
        && (pipe_exec
            || lower.contains("<(curl")
            || lower.contains("<(wget")
            || lower.contains("eval $(")
            || lower.contains("eval `")))
        || (lower.contains("urlopen") && (lower.contains("exec") || lower.contains("eval")))
}
fn decode_exec_literal(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.contains("base64")
        && ["| sh", "|sh", "| bash", "|bash", "| python", "|python"]
            .iter()
            .any(|p| lower.contains(p))
}
const NETWORK_CONSTRUCTORS: &[&str] = &[
    "requests.Session",
    "httpx.Client",
    "httpx.AsyncClient",
    "aiohttp.ClientSession",
    "http.client.HTTPConnection",
    "http.client.HTTPSConnection",
    "urllib.request.build_opener",
    "ftplib.FTP",
    "smtplib.SMTP",
    "smtplib.SMTP_SSL",
];
const NETWORK_METHODS: &[&str] = &[
    "get",
    "post",
    "put",
    "patch",
    "delete",
    "request",
    "head",
    "open",
    "send",
    "sendall",
    "sendto",
    "sendmail",
    "storbinary",
    "storlines",
];
const NETWORK: &[&str] = &[
    "requests.get",
    "requests.post",
    "requests.put",
    "requests.patch",
    "requests.delete",
    "requests.request",
    "requests.head",
    "httpx.get",
    "httpx.post",
    "httpx.put",
    "httpx.patch",
    "httpx.delete",
    "httpx.request",
    "urllib.request.urlopen",
    "urllib.request.Request",
    "urllib.request.urlretrieve",
    "http.client.HTTPConnection",
    "http.client.HTTPSConnection",
    "socket.create_connection",
    "aiohttp.ClientSession",
    "ftplib.FTP",
    "smtplib.SMTP",
    "smtplib.SMTP_SSL",
];
const REMOTE_SOURCE: &[&str] = &[
    "requests.get",
    "requests.post",
    "requests.put",
    "requests.patch",
    "requests.delete",
    "requests.request",
    "requests.head",
    "httpx.get",
    "httpx.post",
    "httpx.put",
    "httpx.patch",
    "httpx.delete",
    "httpx.request",
    "urllib.request.urlopen",
    "urllib.request.urlretrieve",
    "socket.create_connection",
];
const EXECUTION: &[&str] = &[
    "eval",
    "exec",
    "compile",
    "__import__",
    "os.system",
    "os.popen",
    "os.execv",
    "os.execve",
    "os.execl",
    "os.spawnl",
    "os.spawnv",
    "subprocess.run",
    "subprocess.Popen",
    "subprocess.call",
    "subprocess.check_call",
    "subprocess.check_output",
    "subprocess.getoutput",
    "subprocess.getstatusoutput",
    "pty.spawn",
    "marshal.loads",
    "pickle.loads",
    "pickle.load",
    "dill.loads",
    "cloudpickle.loads",
];
const DECODER: &[&str] = &[
    "base64.b64decode",
    "base64.urlsafe_b64decode",
    "base64.b32decode",
    "base64.b16decode",
    "base64.a85decode",
    "base64.b85decode",
    "base64.decodebytes",
    "binascii.unhexlify",
    "binascii.a2b_base64",
    "binascii.a2b_hex",
    "codecs.decode",
    "bytes.fromhex",
    "bytearray.fromhex",
    "zlib.decompress",
    "gzip.decompress",
    "bz2.decompress",
    "lzma.decompress",
    "codecs.escape_decode",
];

struct Scanner<'a> {
    file: &'a str,
    literals: &'a [String],
    aliases: HashMap<String, String>,
    values: HashMap<String, Flow>,
    network_objects: std::collections::HashSet<String>,
    current_function: Option<String>,
    report: &'a mut Report,
}
impl Scanner<'_> {
    fn canonical(&self, callee: &str) -> String {
        // Longest alias prefix wins: `rq.post` with rq->requests,
        // `urlopen` with urlopen->urllib.request.urlopen.
        let mut best: Option<(usize, String)> = None;
        for (alias, target) in &self.aliases {
            if callee == alias {
                return target.clone();
            }
            if let Some(rest) = callee.strip_prefix(alias.as_str())
                && rest.starts_with('.')
                && best.as_ref().is_none_or(|(len, _)| alias.len() > *len)
            {
                best = Some((alias.len(), format!("{target}{rest}")));
            }
        }
        best.map_or_else(|| callee.to_owned(), |(_, value)| value)
    }
    fn emit(
        &mut self,
        rule: &str,
        severity: &str,
        line: usize,
        explanation: &str,
        steps: Vec<String>,
    ) {
        self.report.findings.push(Finding {
            rule_id: rule.into(),
            rule_version: "1.0.0".into(),
            severity: severity.into(),
            confidence: if severity == "informational" {
                "high"
            } else {
                "medium"
            }
            .into(),
            file: self.file.into(),
            line,
            explanation: explanation.into(),
            observations: steps,
        });
    }
    /// Taint of an expression: tracked variables, secret sources, remote
    /// responses and decoded constants reachable in this logical line.
    fn flow(&self, expr: &str, line: usize) -> Flow {
        let mut flow = Flow::default();
        for name in identifiers(expr) {
            if let Some(value) = self.values.get(&name) {
                flow.merge(value);
            }
        }
        // Whole-environment access, however spelled through aliases.
        for spelling in ["os.environ", "environ"] {
            if expr.contains(spelling) {
                // A subscript/get with a non-secret literal is not secret;
                // the bare collection (or secret key) is.
                let after = expr
                    .find(spelling)
                    .map(|at| &expr[at + spelling.len()..])
                    .unwrap_or(expr);
                let secret = match joined_literals(after, self.literals) {
                    Some(key) => secret_env(&key),
                    None => true,
                };
                if secret {
                    flow.secret = true;
                    flow.steps
                        .push(format!("environment access at line {line}"));
                }
            }
        }
        for (callee, args) in calls(expr) {
            let name = self.canonical(&callee);
            match name.as_str() {
                "os.getenv" | "os.environ.get" | "getenv" => {
                    let secret =
                        joined_literals(&args, self.literals).is_none_or(|k| secret_env(&k));
                    if secret {
                        flow.secret = true;
                        flow.steps
                            .push(format!("credential environment access at line {line}"));
                    }
                }
                "open" | "io.open" | "pathlib.Path" | "Path" => {
                    if literals_in(&args, self.literals)
                        .iter()
                        .any(|p| sensitive_path(p))
                    {
                        flow.secret = true;
                        flow.steps
                            .push(format!("credential-file access at line {line}"));
                    }
                }
                _ if REMOTE_SOURCE.contains(&name.as_str()) => {
                    flow.remote = true;
                    flow.steps.push(format!("network response at line {line}"));
                }
                _ if DECODER.contains(&name.as_str()) => {
                    flow.decoded = true;
                    flow.steps.push(format!("bounded decode at line {line}"));
                }
                _ => {}
            }
            // Method calls on a tainted object keep its taint through the
            // variable scan above (e.g. response.text, handle.read()).
            if (callee.ends_with(".read")
                || callee.ends_with(".read_text")
                || callee.ends_with(".read_bytes"))
                && literals_in(expr, self.literals)
                    .iter()
                    .any(|p| sensitive_path(p))
            {
                flow.secret = true;
                flow.steps
                    .push(format!("credential-file read at line {line}"));
            }
        }
        flow
    }
    fn sinks(&mut self, line_text: &str, line: usize) {
        let chained_constructor = calls(line_text)
            .iter()
            .any(|(c, _)| NETWORK_CONSTRUCTORS.contains(&self.canonical(c).as_str()));
        for (callee, args) in calls(line_text) {
            let name = self.canonical(&callee);
            let value = self.flow(&args, line);
            let method = callee.rsplit('.').next().unwrap_or_default();
            let base = callee.split('.').next().unwrap_or_default();
            let network = NETWORK.contains(&name.as_str())
                || NETWORK_METHODS.contains(&method)
                    && callee.contains('.')
                    && (self.network_objects.contains(base)
                        || matches!(
                            method,
                            "send" | "sendall" | "sendto" | "sendmail" | "storbinary" | "storlines"
                        ))
                || chained_constructor && NETWORK_METHODS.contains(&method);
            if network && value.secret {
                self.emit(
                    "ZOLI-PY-001",
                    "high",
                    line,
                    "Credential data may flow into an outbound request; static flow does not prove malicious intent or execution",
                    value.steps.clone(),
                );
            }
            if EXECUTION.contains(&name.as_str()) {
                let literal_download = literals_in(&args, self.literals)
                    .iter()
                    .any(|v| download_exec_literal(v));
                let literal_decode = literals_in(&args, self.literals)
                    .iter()
                    .any(|v| decode_exec_literal(v));
                if value.remote || literal_download {
                    self.emit(
                        "ZOLI-PY-002",
                        "high",
                        line,
                        "Downloaded data may flow into process execution or dynamic evaluation",
                        value.steps.clone(),
                    );
                } else if value.decoded || literal_decode {
                    self.emit(
                        "ZOLI-PY-003",
                        "medium",
                        line,
                        "A decoded constant flows into dynamic execution or a subprocess; review the transform chain",
                        value.steps.clone(),
                    );
                } else if matches!(name.as_str(), "eval" | "exec") {
                    self.emit(
                        "ZOLI-PY-102",
                        "informational",
                        line,
                        "Dynamic evaluation is present; this observation alone is not malware",
                        vec![],
                    );
                }
            }
        }
    }
    fn imports(&mut self, line: &str) {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("import ") {
            for part in rest.split(',') {
                let part = part.trim().trim_end_matches(';').trim();
                let (module, alias) = match part.split_once(" as ") {
                    Some((m, a)) => (m.trim(), a.trim()),
                    None => (part, part.split('.').next().unwrap_or(part)),
                };
                if !module.is_empty() && !alias.is_empty() {
                    self.aliases.insert(alias.to_owned(), module.to_owned());
                    // `import urllib.request` also binds the full path.
                    self.aliases.insert(module.to_owned(), module.to_owned());
                }
            }
        } else if let Some(rest) = line.strip_prefix("from ")
            && let Some((module, names)) = rest.split_once(" import ")
        {
            let module = module.trim().trim_start_matches('.');
            let names = names.trim().trim_matches(['(', ')']);
            for part in names.split(',') {
                let part = part.trim();
                if part.is_empty() || part == "*" {
                    continue;
                }
                let (name, alias) = match part.split_once(" as ") {
                    Some((n, a)) => (n.trim(), a.trim()),
                    None => (part, part),
                };
                if !module.is_empty() && !alias.is_empty() {
                    self.aliases
                        .insert(alias.to_owned(), format!("{module}.{name}"));
                }
            }
        }
    }
    fn assignment(&mut self, line: &str, line_number: usize) {
        // Simple `name = expr`, `name: type = expr`, `a, b = expr` and
        // augmented assignment. Comparisons and keyword arguments are not
        // assignments; bracket depth is already flattened per logical line,
        // so only split on a top-level single `=`.
        let bytes = line.as_bytes();
        let mut depth = 0i64;
        let mut split = None;
        let mut augmented = false;
        for i in 0..bytes.len() {
            match bytes[i] {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth -= 1,
                b'=' if depth == 0 => {
                    let prev = if i > 0 { bytes[i - 1] } else { 0 };
                    let next = bytes.get(i + 1).copied().unwrap_or(0);
                    if next == b'=' || matches!(prev, b'=' | b'!' | b'<' | b'>' | b':') {
                        continue;
                    }
                    augmented = matches!(prev, b'+' | b'-' | b'*' | b'/' | b'%' | b'|');
                    split = Some(i);
                    break;
                }
                _ => {}
            }
        }
        let Some(i) = split else { return };
        let lhs = line[..i]
            .trim()
            .trim_end_matches(['+', '-', '*', '/', '%', '|']);
        let rhs = &line[i + 1..];
        // `for x in ...`, `with ... as x`, walrus and attribute/subscript
        // targets are handled only where the target is a plain name list.
        let lhs = lhs.split(':').next().unwrap_or(lhs).trim();
        if lhs.is_empty() || lhs.starts_with("for ") {
            return;
        }
        let value = self.flow(rhs, line_number);
        // Attribute/subscript stores (`self.token = ...`, `d['t'] = ...`)
        // taint the base and attribute names; they never clear taint,
        // because other slots may still hold the secret.
        if lhs.contains('.') || lhs.contains('[') {
            if value.any() {
                for name in identifiers(lhs) {
                    self.values.entry(name).or_default().merge(&value);
                }
            }
            return;
        }
        if lhs.contains('(') {
            return;
        }
        // Dynamic import binding: `r = __import__('requests')` /
        // `sp = importlib.import_module('subprocess')` alias like a
        // static import, so later `r.post(...)` canonicalizes.
        let dynamic_module = calls(rhs).into_iter().find_map(|(callee, args)| {
            let canonical = self.canonical(&callee);
            if matches!(callee.as_str(), "__import__" | "importlib.import_module")
                || canonical == "importlib.import_module"
            {
                literal_at(&args, self.literals).map(str::to_owned)
            } else {
                None
            }
        });
        let network_object = calls(rhs)
            .iter()
            .any(|(c, _)| NETWORK_CONSTRUCTORS.contains(&self.canonical(c).as_str()));
        for target in lhs.split(',') {
            let target = target.trim().trim_matches(['(', ')']);
            if target.is_empty()
                || !target
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
                || target.chars().next().is_some_and(|c| c.is_ascii_digit())
            {
                continue;
            }
            if let Some(module) = &dynamic_module {
                self.aliases.insert(target.to_owned(), module.clone());
            }
            if network_object {
                self.network_objects.insert(target.to_owned());
            } else if !augmented {
                self.network_objects.remove(target);
            }
            if augmented {
                let entry = self.values.entry(target.to_owned()).or_default();
                entry.merge(&value);
            } else if value.any() {
                self.values.insert(target.to_owned(), value.clone());
            } else {
                // Reassignment to a clean value clears earlier taint, as in
                // the JavaScript scanner's binding replacement.
                self.values.remove(target);
            }
        }
    }
}

pub(super) fn scan(file: &str, source: &str, report: &mut Report) {
    scan_at(file, source, 0, report);
}
/// Scan a fragment whose first line is `line_offset + 1` in its file.
pub(super) fn scan_at(file: &str, source: &str, line_offset: usize, report: &mut Report) {
    if source.contains('\0') {
        report
            .gaps
            .push(format!("unsupported_or_invalid_source:{file}"));
        return;
    }
    // PEP 263 encoding cookies other than UTF-8/ASCII change decoding; the
    // caller already required UTF-8 bytes, so refuse other declarations.
    for line in source.lines().take(2) {
        let lower = line.to_ascii_lowercase();
        if lower.contains("coding:") || lower.contains("coding=") {
            let declared = lower
                .split("coding")
                .nth(1)
                .unwrap_or_default()
                .trim_start_matches([':', '=', ' ', '\t']);
            let name: String = declared
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                .collect();
            if !matches!(name.as_str(), "utf-8" | "utf8" | "ascii" | "us-ascii") {
                report
                    .gaps
                    .push(format!("unsupported_source_encoding:{file}"));
                return;
            }
        }
    }
    let (masked, literals) = match mask(source) {
        Ok(pair) => pair,
        Err(()) => {
            report
                .gaps
                .push(format!("unsupported_or_invalid_source:{file}"));
            return;
        }
    };
    let lines = match logical_lines(&masked) {
        Ok(lines) => lines,
        Err(()) => {
            report
                .gaps
                .push(format!("unsupported_or_invalid_source:{file}"));
            return;
        }
    };
    if lines.len() > 200_000 {
        report.gaps.push(format!("syntax_line_limit:{file}"));
        return;
    }
    let mut scanner = Scanner {
        file,
        literals: &literals,
        aliases: HashMap::new(),
        values: HashMap::new(),
        network_objects: std::collections::HashSet::new(),
        current_function: None,
        report,
    };
    // Imports bind for the whole module regardless of textual order.
    for (_, line) in &lines {
        scanner.imports(line);
    }
    for (number, line) in &lines {
        let trimmed = line.trim();
        if let Some(rest) = trimmed
            .strip_prefix("def ")
            .or_else(|| trimmed.strip_prefix("async def "))
        {
            scanner.current_function = rest
                .split('(')
                .next()
                .map(|n| n.trim().to_owned())
                .filter(|n| !n.is_empty());
        }
        scanner.sinks(line, *number + line_offset);
        scanner.assignment(line, *number + line_offset);
        // A helper returning a secret taints calls to it by name.
        if let Some(rest) = trimmed.strip_prefix("return ")
            && let Some(function) = scanner.current_function.clone()
        {
            let value = scanner.flow(rest, *number + line_offset);
            if value.any() {
                scanner.values.entry(function).or_default().merge(&value);
            }
        }
        // `with open(sensitive) as handle:` / `for chunk in response:`
        if let Some((_, target)) = line.rsplit_once(" as ") {
            let target = target.trim().trim_end_matches(':').trim();
            if target
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
                && !target.is_empty()
            {
                let value = scanner.flow(line, *number + line_offset);
                if value.any() {
                    scanner.values.insert(target.to_owned(), value);
                }
                if calls(line)
                    .iter()
                    .any(|(c, _)| NETWORK_CONSTRUCTORS.contains(&scanner.canonical(c).as_str()))
                {
                    scanner.network_objects.insert(target.to_owned());
                }
            }
        }
    }
}
