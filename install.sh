#!/bin/sh
# Zoli installer and uninstaller (Phase 4). POSIX sh; no bashisms.
#
# Downloads one exact, versioned release archive from an immutable release
# URL, verifies its SHA-256 against the release SHA256SUMS (and against
# --expected-sha256 when given) before extracting anything, smoke-tests
# the extracted binary, and installs it atomically. It never resolves
# "latest", never overwrites an existing config silently, and refuses
# unsupported platforms, checksum mismatches and foreign binaries.
# See docs/install.md.
set -eu
umask 022

DEFAULT_BASE_URL="https://github.com/vyusec/zoli/releases/download"

version=${ZOLI_VERSION:-}
bin_dir=""
prefix=""
zoli_home=${ZOLI_HOME:-}
feed_url=""
feed_key=""
expected_sha256=""
base_url=${ZOLI_INSTALL_BASE_URL:-$DEFAULT_BASE_URL}
force=0
force_config=0
require_config=0
dry_run=0
uninstall=0
purge=0

usage() {
    cat <<'EOF'
Usage: install.sh --version X.Y.Z [options]
       install.sh --uninstall [--purge] [options]

Install options:
  --version X.Y.Z        Exact release version to install (required;
                         ZOLI_VERSION may supply it). "latest" is refused.
  --bin-dir DIR          Install the binary into DIR
                         (default: ~/.local/bin).
  --prefix DIR           Install into DIR/bin (conflicts with --bin-dir).
  --zoli-home DIR        Zoli home for config/record
                         (default: $ZOLI_HOME or ~/.zoli).
  --feed-url URL         Pinned feed URL (https, ending in /feed) written
                         to a new config.json; requires --feed-key.
  --feed-key KEY         Base64 Ed25519 public key (32 bytes) written to
                         a new config.json; requires --feed-url.
  --force-config         Replace an existing config.json (a backup is
                         kept beside it). Without this flag an existing
                         config is never touched.
  --require-config       Fail unless a config.json exists or is written
                         from --feed-url/--feed-key.
  --expected-sha256 HEX  Also require the archive SHA-256 to equal HEX.
                         Pin this in CI; it protects against a replaced
                         SHA256SUMS file.
  --base-url URL         Release download base (default:
                         https://github.com/vyusec/zoli/releases/download).
                         Non-HTTPS bases are refused unless
                         ZOLI_INSTALL_ALLOW_INSECURE_BASE=1 and the base
                         is file:// or http:// on localhost/127.0.0.1
                         (test fixtures only).
  --force                Replace/remove a binary that has no matching
                         install record.
  --dry-run              Print the plan and exit without changing
                         anything.
  -h, --help             This help.

Uninstall options:
  --uninstall            Remove shims (shell + CI) and the binary.
                         Config, audit log and cache are kept.
  --purge                With --uninstall, also delete the whole Zoli
                         home (config, audit log, cache, state).
EOF
}

die() {
    printf 'install.sh: %s\n' "$1" >&2
    exit 1
}

note() {
    printf '%s\n' "$1"
}

warn() {
    printf 'install.sh: warning: %s\n' "$1" >&2
}

while [ $# -gt 0 ]; do
    case $1 in
        --version) [ $# -ge 2 ] || die "--version needs a value"; version=$2; shift 2 ;;
        --bin-dir) [ $# -ge 2 ] || die "--bin-dir needs a value"; bin_dir=$2; shift 2 ;;
        --prefix) [ $# -ge 2 ] || die "--prefix needs a value"; prefix=$2; shift 2 ;;
        --zoli-home) [ $# -ge 2 ] || die "--zoli-home needs a value"; zoli_home=$2; shift 2 ;;
        --feed-url) [ $# -ge 2 ] || die "--feed-url needs a value"; feed_url=$2; shift 2 ;;
        --feed-key) [ $# -ge 2 ] || die "--feed-key needs a value"; feed_key=$2; shift 2 ;;
        --expected-sha256) [ $# -ge 2 ] || die "--expected-sha256 needs a value"; expected_sha256=$2; shift 2 ;;
        --base-url) [ $# -ge 2 ] || die "--base-url needs a value"; base_url=$2; shift 2 ;;
        --force) force=1; shift ;;
        --force-config) force_config=1; shift ;;
        --require-config) require_config=1; shift ;;
        --dry-run) dry_run=1; shift ;;
        --uninstall) uninstall=1; shift ;;
        --purge) purge=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option: $1 (see --help)" ;;
    esac
done

[ -n "${HOME:-}" ] || die "HOME is not set"
if [ -n "$prefix" ] && [ -n "$bin_dir" ]; then
    die "--prefix and --bin-dir conflict"
fi
if [ -n "$prefix" ]; then
    bin_dir="$prefix/bin"
fi
if [ -z "$bin_dir" ]; then
    bin_dir="$HOME/.local/bin"
fi
if [ -z "$zoli_home" ]; then
    zoli_home="$HOME/.zoli"
fi
case $bin_dir in
    /*) ;;
    *) die "bin directory must be an absolute path: $bin_dir" ;;
esac
case $zoli_home in
    /*) ;;
    *) die "Zoli home must be an absolute path: $zoli_home" ;;
esac
case $bin_dir$zoli_home in
    *[![:print:]]*) die "bin directory and Zoli home must not contain control characters" ;;
esac
# Strip trailing slashes (but keep "/") so identity checks below compare
# canonical spellings, and refuse "." / ".." components outright: a purge
# target like "$HOME/.." must never reach rm -rf.
while [ "$bin_dir" != "/" ] && [ "${bin_dir%/}" != "$bin_dir" ]; do bin_dir=${bin_dir%/}; done
while [ "$zoli_home" != "/" ] && [ "${zoli_home%/}" != "$zoli_home" ]; do zoli_home=${zoli_home%/}; done
case $bin_dir in
    */.|*/..|*/./*|*/../*) die "bin directory must not contain . or .. components: $bin_dir" ;;
esac
case $zoli_home in
    */.|*/..|*/./*|*/../*) die "Zoli home must not contain . or .. components: $zoli_home" ;;
esac
binary="$bin_dir/zoli"
config_file="$zoli_home/config.json"
record_file="$zoli_home/install.json"

json_escape() {
    printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$1" | awk '{print $NF}'
    else
        die "no SHA-256 tool found (need sha256sum, shasum or openssl)"
    fi
}

# Print one string field from the install record (empty when absent).
recorded_field() {
    if [ -f "$record_file" ]; then
        sed -n "s/.*\"$1\": *\"\([^\"]*\)\".*/\1/p" "$record_file" | head -n 1
    fi
}

# ---------------------------------------------------------------- uninstall
if [ "$uninstall" -eq 1 ]; then
    if [ -n "$version" ] || [ -n "$feed_url" ] || [ -n "$feed_key" ] || \
        [ -n "$expected_sha256" ] || [ "$force_config" -eq 1 ] || \
        [ "$require_config" -eq 1 ]; then
        die "install-only options (--version/--feed-url/--feed-key/--expected-sha256/--force-config/--require-config) do not apply with --uninstall"
    fi
    if [ "$purge" -eq 1 ]; then
        case $zoli_home in
            /|"$HOME")
                die "refusing to purge unsafe Zoli home: $zoli_home" ;;
            /*/*) ;;
            *) die "refusing to purge a top-level directory as Zoli home: $zoli_home" ;;
        esac
        case $HOME in
            "$zoli_home"/*)
                die "refusing to purge $zoli_home: it contains your home directory" ;;
        esac
    fi
    if [ "$dry_run" -eq 1 ]; then
        note "Would remove shims and binary: $binary"
        if [ "$purge" -eq 1 ]; then
            note "Would purge Zoli home: $zoli_home"
        else
            note "Would keep config, audit log and cache in: $zoli_home"
        fi
        exit 0
    fi
    if [ -e "$binary" ] || [ -L "$binary" ]; then
        if [ ! -f "$binary" ] && [ ! -L "$binary" ]; then
            die "refusing to remove a non-regular file: $binary"
        fi
        if [ -L "$binary" ] && [ "$force" -ne 1 ]; then
            die "refusing to remove a symlinked binary without --force: $binary"
        fi
        if [ -f "$binary" ] && [ "$force" -ne 1 ]; then
            recorded=$(recorded_field binary_sha256)
            recorded_binary=$(recorded_field binary)
            actual=$(sha256_of "$binary")
            if [ -z "$recorded" ] || [ "$recorded" != "$actual" ] || \
                [ "$recorded_binary" != "$(json_escape "$binary")" ]; then
                die "binary has no matching install record; refusing to remove a foreign or modified file without --force: $binary"
            fi
        fi
        failures=0
        for shell_name in bash zsh fish; do
            if ! HOME="$HOME" ZOLI_HOME="$zoli_home" "$binary" shims uninstall --shell "$shell_name" >/dev/null 2>&1; then
                warn "could not uninstall $shell_name shims"
                failures=1
            fi
        done
        if ! HOME="$HOME" ZOLI_HOME="$zoli_home" "$binary" shims uninstall --ci >/dev/null 2>&1; then
            warn "could not uninstall CI PATH shims"
            failures=1
        fi
        if [ "$failures" -ne 0 ] && [ "$force" -ne 1 ]; then
            die "shim uninstall failed; binary kept so you can fix the problem and retry (or use --force)"
        fi
        rm -f "$binary"
        note "Removed $binary"
    else
        note "No binary at $binary; nothing to remove"
    fi
    rm -f "$record_file"
    if [ "$purge" -eq 1 ]; then
        if [ -d "$zoli_home" ]; then
            if [ ! -e "$config_file" ] && [ ! -d "$zoli_home/cache" ] && [ ! -d "$zoli_home/log" ] && [ "$force" -ne 1 ]; then
                die "refusing to purge $zoli_home: it does not look like a Zoli home (no config/cache/log); use --force to override"
            fi
            rm -rf "$zoli_home"
            note "Purged $zoli_home"
        fi
    else
        note "Kept config, audit log and cache in $zoli_home (use --purge to delete them)"
    fi
    exit 0
fi
[ "$purge" -eq 0 ] || die "--purge only applies with --uninstall"

# ------------------------------------------------------------------- install
# Version: exact only. Accept and strip one leading v.
case $version in
    v*) version=${version#v} ;;
esac
[ -n "$version" ] || die "--version is required; this installer never resolves \"latest\""
case $version in
    *[!0-9A-Za-z.-]*|*..*|.*|*.|*-|*-.*|*.-*)
        die "invalid version: $version" ;;
esac
# Require a numeric X.Y.Z core.
core=${version%%-*}
case $core in
    [0-9]*.[0-9]*.[0-9]*) ;;
    *) die "version must look like X.Y.Z (optionally -prerelease): $version" ;;
esac
case $core in
    *[!0-9.]*) die "version core must be numeric X.Y.Z: $version" ;;
esac

if [ -n "$expected_sha256" ]; then
    case $expected_sha256 in
        *[!0-9a-f]*) die "--expected-sha256 must be lowercase hex" ;;
    esac
    [ "${#expected_sha256}" -eq 64 ] || die "--expected-sha256 must be 64 hex characters"
fi

# Platform: exactly the ADR-001 release matrix. Linux arm64 is not a
# release target and is refused rather than silently approximated.
os_name=${ZOLI_INSTALL_OS:-$(uname -s)}
arch_name=${ZOLI_INSTALL_ARCH:-$(uname -m)}
case $os_name:$arch_name in
    Linux:x86_64|Linux:amd64) target="x86_64-unknown-linux-musl" ;;
    Darwin:x86_64) target="x86_64-apple-darwin" ;;
    Darwin:arm64|Darwin:aarch64) target="aarch64-apple-darwin" ;;
    *) die "unsupported platform: $os_name/$arch_name (releases: Linux x86_64 musl, macOS x86_64, macOS arm64)" ;;
esac

# Base URL policy: HTTPS by default. The insecure override exists for
# local test fixtures only and still requires checksum verification.
base_url=${base_url%/}
case $base_url in
    https://*)
        case $base_url in
            *'@'*|*'?'*|*'#'*|*' '*|*'"'*|*"\\"*)
                die "base URL must not contain credentials, query or fragment" ;;
        esac
        ;;
    file://*|http://localhost|http://localhost:*|http://localhost/*|http://127.0.0.1|http://127.0.0.1:*|http://127.0.0.1/*)
        if [ "${ZOLI_INSTALL_ALLOW_INSECURE_BASE:-}" != "1" ]; then
            die "non-HTTPS base URL refused; set ZOLI_INSTALL_ALLOW_INSECURE_BASE=1 only for local test fixtures"
        fi
        warn "using insecure base URL override (test fixture mode): $base_url"
        ;;
    *) die "base URL must be https:// (got: $base_url)" ;;
esac

archive="zoli-$version-$target.tar.gz"
archive_url="$base_url/v$version/$archive"
sums_url="$base_url/v$version/SHA256SUMS"

# Config policy, validated before any download.
if [ -n "$feed_url" ] || [ -n "$feed_key" ]; then
    if [ -z "$feed_url" ] || [ -z "$feed_key" ]; then
        die "--feed-url and --feed-key must be given together"
    fi
    case $feed_url in
        https://*/feed) ;;
        *) die "--feed-url must be https and end in /feed" ;;
    esac
    case $feed_url in
        *'@'*|*'?'*|*'#'*|*' '*|*'"'*|*"\\"*)
            die "--feed-url must not contain credentials, query or fragment" ;;
    esac
    feed_host=${feed_url#https://}
    feed_host=${feed_host%%/*}
    case $feed_host in
        *:443) feed_host=${feed_host%:443} ;;
        *:* ) die "--feed-url port must be 443 or omitted" ;;
    esac
    case $feed_host in
        ""|.*|*.|-*|*-|*[!A-Za-z0-9.-]*)
            die "--feed-url host is invalid" ;;
    esac
    [ "${#feed_key}" -eq 44 ] || die "--feed-key must be base64 for exactly 32 bytes (44 characters)"
    case $feed_key in
        *=) ;;
        *) die "--feed-key must be standard base64 with one padding character" ;;
    esac
    key_body=${feed_key%=}
    case $key_body in
        *[!A-Za-z0-9+/]*) die "--feed-key must be standard base64" ;;
    esac
    # 32 bytes = 43 base64 chars + "="; the last char carries only two
    # significant bits, so only A/Q/g/w can encode a 32-byte key. Reject
    # anything else here instead of writing a config zoli refuses.
    case $key_body in
        *[AQgw]) ;;
        *) die "--feed-key is not a canonical base64 encoding of 32 bytes" ;;
    esac
elif [ "$force_config" -eq 1 ]; then
    die "--force-config requires --feed-url and --feed-key"
fi
config_action="keep"
if [ -e "$config_file" ]; then
    if [ -n "$feed_url" ] && [ "$force_config" -eq 1 ]; then
        config_action="replace"
    elif [ -n "$feed_url" ]; then
        warn "config already exists and will not be touched: $config_file (use --force-config to replace it, with backup)"
        config_action="keep"
    fi
elif [ -n "$feed_url" ]; then
    config_action="write"
else
    config_action="none"
    if [ "$require_config" -eq 1 ]; then
        die "no config at $config_file and no --feed-url/--feed-key given (--require-config)"
    fi
fi

if [ "$dry_run" -eq 1 ]; then
    note "Would download: $archive_url"
    note "Would verify SHA-256 against: $sums_url"
    if [ -n "$expected_sha256" ]; then
        note "Would also require archive SHA-256: $expected_sha256"
    fi
    note "Would install: $binary (version $version, target $target)"
    case $config_action in
        write) note "Would write new config: $config_file" ;;
        replace) note "Would replace config (with backup): $config_file" ;;
        keep) note "Would keep existing config: $config_file" ;;
        none) note "Would not write a config; feed commands will refuse until $config_file is created" ;;
    esac
    exit 0
fi

work_dir=$(mktemp -d "${TMPDIR:-/tmp}/zoli-install.XXXXXX")
trap 'rm -rf "$work_dir"' EXIT INT TERM

download() {
    # $1 = URL, $2 = destination. Partial downloads never reach $2's
    # caller as success: curl/wget fail on HTTP errors and truncation.
    case $1 in
        file://*)
            src=${1#file://}
            [ -f "$src" ] || die "fixture file not found: $src"
            cp "$src" "$2"
            ;;
        https://*)
            if command -v curl >/dev/null 2>&1; then
                curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 -o "$2" "$1" \
                    || die "download failed: $1"
            elif command -v wget >/dev/null 2>&1; then
                wget -q -O "$2" "$1" || die "download failed: $1"
            else
                die "need curl or wget to download"
            fi
            ;;
        http://*)
            if command -v curl >/dev/null 2>&1; then
                curl -fsSL --retry 3 -o "$2" "$1" || die "download failed: $1"
            elif command -v wget >/dev/null 2>&1; then
                wget -q -O "$2" "$1" || die "download failed: $1"
            else
                die "need curl or wget to download"
            fi
            ;;
        *) die "unsupported download URL: $1" ;;
    esac
    [ -s "$2" ] || die "downloaded file is empty: $1"
}

note "Downloading zoli $version ($target)"
download "$sums_url" "$work_dir/SHA256SUMS"
download "$archive_url" "$work_dir/$archive"

# Exactly one well-formed entry for this archive.
matches=$(awk -v name="$archive" '$2 == name || $2 == "*" name {print $1}' "$work_dir/SHA256SUMS")
match_count=$(printf '%s\n' "$matches" | grep -c . || true)
[ "$match_count" -eq 1 ] || die "SHA256SUMS must contain exactly one entry for $archive (found $match_count)"
expected_from_sums=$matches
case $expected_from_sums in
    *[!0-9a-f]*) die "SHA256SUMS entry for $archive is not lowercase hex" ;;
esac
[ "${#expected_from_sums}" -eq 64 ] || die "SHA256SUMS entry for $archive is not a SHA-256 digest"
actual_sha256=$(sha256_of "$work_dir/$archive")
if [ "$actual_sha256" != "$expected_from_sums" ]; then
    die "checksum mismatch for $archive: SHA256SUMS says $expected_from_sums, downloaded file is $actual_sha256; nothing installed"
fi
if [ -n "$expected_sha256" ] && [ "$actual_sha256" != "$expected_sha256" ]; then
    die "checksum mismatch for $archive: pinned --expected-sha256 is $expected_sha256, downloaded file is $actual_sha256; nothing installed"
fi
note "Verified SHA-256: $actual_sha256"

# Archive contents are a closed set; anything else refuses extraction.
member_root="zoli-$version-$target"
members=$(tar -tzf "$work_dir/$archive") || die "cannot list archive contents"
printf '%s\n' "$members" | while IFS= read -r member; do
    case $member in
        "$member_root"|"$member_root/"|"$member_root/zoli"|"$member_root/LICENSE"|"$member_root/NOTICE") ;;
        *) printf 'install.sh: unexpected archive member: %s\n' "$member" >&2; exit 1 ;;
    esac
done || die "archive contents refused; nothing installed"
# Exactly the closed set, each once: duplicates, a missing LICENSE/NOTICE
# or extra members all refuse, so a second appended "zoli" entry can never
# smuggle different bytes past the version smoke test.
for required in zoli LICENSE NOTICE; do
    count=$(printf '%s\n' "$members" | grep -cx "$member_root/$required" || true)
    [ "$count" -eq 1 ] \
        || die "archive must contain exactly one $member_root/$required (found $count); nothing installed"
done
member_count=$(printf '%s\n' "$members" | grep -c . || true)
root_count=$(printf '%s\n' "$members" | grep -cx "$member_root/\{0,1\}" || true)
[ "$member_count" -eq $((3 + root_count)) ] && [ "$root_count" -le 1 ] \
    || die "archive member set is not exactly zoli, LICENSE and NOTICE; nothing installed"
# Only regular files (and the optional root directory): a symlinked or
# device "zoli" member must not be followed or materialised.
member_types=$(tar -tvzf "$work_dir/$archive" | cut -c1 | sort -u | tr -d '\n')
case $member_types in
    -|d-|-d) ;;
    *) die "archive members must be regular files; nothing installed" ;;
esac

# Foreign-binary guard runs before anything is created or extracted: an
# existing binary is only replaced when the install record (path and
# digest) proves this installer put it there, or with --force.
if [ -e "$binary" ] || [ -L "$binary" ]; then
    if [ -L "$binary" ] || [ ! -f "$binary" ]; then
        [ "$force" -eq 1 ] || die "existing $binary is not a regular file; refusing to replace without --force"
    elif [ "$force" -ne 1 ]; then
        recorded=$(recorded_field binary_sha256)
        recorded_binary=$(recorded_field binary)
        existing_sha256=$(sha256_of "$binary")
        if [ -z "$recorded" ] || [ "$recorded" != "$existing_sha256" ] || \
            [ "$recorded_binary" != "$(json_escape "$binary")" ]; then
            die "existing $binary has no matching install record; refusing to replace a foreign or modified binary without --force"
        fi
    fi
fi

mkdir -p "$bin_dir" "$zoli_home"
chmod 700 "$zoli_home" 2>/dev/null || true
tmp_binary=$(mktemp "$bin_dir/.zoli-install.XXXXXX")
trap 'rm -rf "$work_dir"; rm -f "$tmp_binary"' EXIT INT TERM
tar -xzOf "$work_dir/$archive" "$member_root/zoli" > "$tmp_binary" \
    || die "cannot extract binary from archive; nothing installed"
[ -s "$tmp_binary" ] || die "extracted binary is empty; nothing installed"
chmod 755 "$tmp_binary"

# Smoke-test before touching any existing installation.
reported=$("$tmp_binary" --version 2>/dev/null) \
    || die "extracted binary does not run on this platform; nothing installed"
[ "$reported" = "zoli $version" ] \
    || die "extracted binary reports '$reported', expected 'zoli $version'; nothing installed"

# Config first: a config without a binary is harmless; a binary whose
# config write failed halfway would be harder to reason about.
case $config_action in
    write|replace)
        if [ "$config_action" = "replace" ]; then
            cp -p "$config_file" "$config_file.zoli-backup"
            chmod 600 "$config_file.zoli-backup"
            note "Backed up existing config to $config_file.zoli-backup"
        fi
        tmp_config=$(mktemp "$zoli_home/.config.XXXXXX")
        {
            printf '{\n'
            printf '  "config_version": 1,\n'
            printf '  "feed": {\n'
            printf '    "url": "%s",\n' "$(json_escape "$feed_url")"
            printf '    "public_key": "%s"\n' "$(json_escape "$feed_key")"
            printf '  },\n'
            printf '  "policy": { "suspicious": "warn", "max_staleness_hours": 1, "min_publish_age_hours": 24 },\n'
            printf '  "registries": { "npm": ["https://registry.npmjs.org"], "pypi": ["https://pypi.org"] }\n'
            printf '}\n'
        } > "$tmp_config"
        chmod 600 "$tmp_config"
        mv "$tmp_config" "$config_file"
        note "Wrote config: $config_file"
        ;;
    none)
        warn "no config written: feed commands will refuse until $config_file exists with a pinned feed URL/key (see docs/install.md)"
        ;;
    keep) ;;
esac

# Atomic install: same-directory rename over any previous binary.
mv "$tmp_binary" "$binary"
trap 'rm -rf "$work_dir"' EXIT INT TERM
binary_sha256=$(sha256_of "$binary")

tmp_record=$(mktemp "$zoli_home/.install.XXXXXX")
{
    printf '{\n'
    printf '  "version": "%s",\n' "$(json_escape "$version")"
    printf '  "target": "%s",\n' "$(json_escape "$target")"
    printf '  "binary": "%s",\n' "$(json_escape "$binary")"
    printf '  "binary_sha256": "%s",\n' "$binary_sha256"
    printf '  "archive": "%s",\n' "$(json_escape "$archive")"
    printf '  "archive_sha256": "%s"\n' "$actual_sha256"
    printf '}\n'
} > "$tmp_record"
chmod 600 "$tmp_record"
mv "$tmp_record" "$record_file"

note "Installed zoli $version ($target) to $binary"
case ":$PATH:" in
    *":$bin_dir:"*) ;;
    *) warn "$bin_dir is not on PATH; add it before using zoli or its shims" ;;
esac
note "Next: zoli shims install --shell bash   # or --ci in CI"
note "Then: zoli update && zoli doctor"
