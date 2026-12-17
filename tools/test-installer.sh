#!/bin/sh
# Offline Phase 4 installer gate. Builds fixture release archives with a
# fake zoli binary and exercises install.sh end to end over file:// and
# a local HTTP server. No network beyond 127.0.0.1 is used.
set -eu

repo=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/zoli-installer-test.XXXXXX")
server_pid=""
cleanup() {
    if [ -n "$server_pid" ]; then
        kill "$server_pid" 2>/dev/null || true
    fi
    rm -rf "$work"
}
trap cleanup EXIT INT TERM

passed=0
fail() {
    printf 'FAIL: %s\n' "$1" >&2
    exit 1
}
ok() {
    passed=$((passed + 1))
    printf 'ok %d - %s\n' "$passed" "$1"
}
# expect_success <description> <command...>
expect_success() {
    desc=$1; shift
    if "$@" >"$work/last.out" 2>"$work/last.err"; then
        ok "$desc"
    else
        cat "$work/last.out" "$work/last.err" >&2
        fail "$desc (expected success)"
    fi
}
# expect_failure <description> <command...>
expect_failure() {
    desc=$1; shift
    if "$@" >"$work/last.out" 2>"$work/last.err"; then
        cat "$work/last.out" "$work/last.err" >&2
        fail "$desc (expected failure)"
    else
        ok "$desc"
    fi
}

target="x86_64-unknown-linux-musl"
fixture="$work/releases"
make_fixture() {
    # $1 = version
    mkdir -p "$work/fake-$1" "$fixture/v$1"
    cat > "$work/fake-$1/zoli" <<EOF
#!/bin/sh
case "\$1" in
    --version) echo "zoli $1" ;;
    shims) echo "shims \$*" >> "\${ZOLI_HOME:-/nonexistent}/shim-calls.log" ;;
    *) echo "fake zoli" ;;
esac
EOF
    chmod +x "$work/fake-$1/zoli"
    python3 "$repo/tools/package-release.py" --version "$1" --target "$target" \
        --binary "$work/fake-$1/zoli" --out-dir "$fixture/v$1" >/dev/null
}
make_fixture 0.1.0
make_fixture 0.2.0

home="$work/home"
bin_dir="$work/bin"
zoli_home="$work/zoli-home"
mkdir -p "$home"
feed_key="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

install_zoli() {
    HOME="$home" ZOLI_INSTALL_ALLOW_INSECURE_BASE=1 \
        sh "$repo/install.sh" --base-url "file://$fixture" \
        --bin-dir "$bin_dir" --zoli-home "$zoli_home" "$@"
}

# --- dry run changes nothing
expect_success "dry run prints a plan" install_zoli --version 0.1.0 --dry-run
grep -q "Would download" "$work/last.out" || fail "dry run plan missing download line"
[ ! -e "$bin_dir/zoli" ] || fail "dry run installed a binary"
ok "dry run installed nothing"

# --- latest / missing version refused
expect_failure "missing version refused" install_zoli
expect_failure "latest refused" install_zoli --version latest
expect_failure "unsupported platform refused" \
    env HOME="$home" ZOLI_INSTALL_OS=Linux ZOLI_INSTALL_ARCH=aarch64 \
    ZOLI_INSTALL_ALLOW_INSECURE_BASE=1 sh "$repo/install.sh" \
    --base-url "file://$fixture" --bin-dir "$bin_dir" --zoli-home "$zoli_home" \
    --version 0.1.0
expect_failure "insecure base without opt-in refused" \
    env HOME="$home" sh "$repo/install.sh" --base-url "file://$fixture" \
    --bin-dir "$bin_dir" --zoli-home "$zoli_home" --version 0.1.0
expect_failure "require-config without config refused" \
    install_zoli --version 0.1.0 --require-config

# --- install with config
expect_success "install 0.1.0 with feed config" install_zoli --version 0.1.0 \
    --feed-url "https://feed.example.org/feed" --feed-key "$feed_key"
[ "$("$bin_dir/zoli" --version)" = "zoli 0.1.0" ] || fail "installed version mismatch"
ok "installed binary reports 0.1.0"
grep -q '"url": "https://feed.example.org/feed"' "$zoli_home/config.json" \
    || fail "config feed URL missing"
ok "config written with pinned feed"
mode=$(stat -c '%a' "$zoli_home/config.json" 2>/dev/null || stat -f '%Lp' "$zoli_home/config.json")
[ "$mode" = "600" ] || fail "config mode is $mode, expected 600"
ok "config mode is 600"
[ -f "$zoli_home/install.json" ] || fail "install record missing"
ok "install record written"

# --- reinstall is idempotent; config is never silently replaced
expect_success "reinstall same version" install_zoli --version 0.1.0
expect_success "install with different feed keeps config" install_zoli --version 0.1.0 \
    --feed-url "https://other.example.org/feed" --feed-key "$feed_key"
grep -q 'feed.example.org' "$zoli_home/config.json" || fail "config was silently replaced"
ok "existing config kept without --force-config"
expect_success "force-config replaces with backup" install_zoli --version 0.1.0 \
    --feed-url "https://other.example.org/feed" --feed-key "$feed_key" --force-config
grep -q 'other.example.org' "$zoli_home/config.json" || fail "force-config did not replace"
grep -q 'feed.example.org' "$zoli_home/config.json.zoli-backup" || fail "config backup missing"
ok "force-config replaced config and kept a backup"

# --- checksum gates
archive="$fixture/v0.2.0/zoli-0.2.0-$target.tar.gz"
cp "$archive" "$work/archive.bak"
printf 'tampered' >> "$archive"
expect_failure "tampered archive refused" install_zoli --version 0.2.0
[ "$("$bin_dir/zoli" --version)" = "zoli 0.1.0" ] || fail "tampered install replaced binary"
ok "previous binary untouched after checksum mismatch"
cp "$work/archive.bak" "$archive"
expect_failure "wrong --expected-sha256 refused" install_zoli --version 0.2.0 \
    --expected-sha256 "0000000000000000000000000000000000000000000000000000000000000000"
good_sha=$(awk '{print $1}' "$fixture/v0.2.0/SHA256SUMS")
expect_success "upgrade to 0.2.0 with pinned checksum" install_zoli --version 0.2.0 \
    --expected-sha256 "$good_sha"
[ "$("$bin_dir/zoli" --version)" = "zoli 0.2.0" ] || fail "upgrade version mismatch"
ok "upgraded binary reports 0.2.0"

# --- unexpected archive members refuse extraction
mkdir -p "$fixture/v0.3.0/zoli-0.3.0-$target"
sed 's/zoli 0.1.0/zoli 0.3.0/' "$work/fake-0.1.0/zoli" > "$fixture/v0.3.0/zoli-0.3.0-$target/zoli"
chmod +x "$fixture/v0.3.0/zoli-0.3.0-$target/zoli"
printf 'evil\n' > "$fixture/v0.3.0/zoli-0.3.0-$target/evil.sh"
cp "$repo/LICENSE" "$repo/NOTICE" "$fixture/v0.3.0/zoli-0.3.0-$target/"
tar -czf "$fixture/v0.3.0/zoli-0.3.0-$target.tar.gz" -C "$fixture/v0.3.0" "zoli-0.3.0-$target"
(cd "$fixture/v0.3.0" && python3 -c 'import hashlib,sys; data=open(sys.argv[1],"rb").read(); print(hashlib.sha256(data).hexdigest(), sys.argv[1])' "zoli-0.3.0-$target.tar.gz" > SHA256SUMS)
expect_failure "archive with unexpected member refused" install_zoli --version 0.3.0
[ "$("$bin_dir/zoli" --version)" = "zoli 0.2.0" ] || fail "unexpected-member install replaced binary"
ok "previous binary untouched after unexpected-member refusal"

# --- foreign binary guard
foreign_bin="$work/foreign-bin"
mkdir -p "$foreign_bin"
printf '#!/bin/sh\necho foreign\n' > "$foreign_bin/zoli"
chmod +x "$foreign_bin/zoli"
expect_failure "foreign binary not replaced" \
    env HOME="$home" ZOLI_INSTALL_ALLOW_INSECURE_BASE=1 sh "$repo/install.sh" \
    --base-url "file://$fixture" --bin-dir "$foreign_bin" \
    --zoli-home "$work/foreign-home" --version 0.1.0
grep -q foreign "$foreign_bin/zoli" || fail "foreign binary was replaced"
ok "foreign binary preserved"

# --- local HTTP fixture
port_file="$work/port"
python3 - "$fixture" "$port_file" <<'PY' &
import http.server, socketserver, sys
handler = lambda *a, **kw: http.server.SimpleHTTPRequestHandler(*a, directory=sys.argv[1], **kw)
with socketserver.TCPServer(("127.0.0.1", 0), handler) as server:
    with open(sys.argv[2], "w") as handle:
        handle.write(str(server.server_address[1]))
    server.serve_forever()
PY
server_pid=$!
attempt=0
while [ ! -s "$port_file" ] && [ "$attempt" -lt 50 ]; do
    sleep 0.1
    attempt=$((attempt + 1))
done
[ -s "$port_file" ] || fail "local HTTP fixture did not start"
port=$(cat "$port_file")
expect_success "install over local HTTP fixture" \
    env HOME="$home" ZOLI_INSTALL_ALLOW_INSECURE_BASE=1 sh "$repo/install.sh" \
    --base-url "http://127.0.0.1:$port" --bin-dir "$work/http-bin" \
    --zoli-home "$work/http-home" --version 0.1.0
[ "$("$work/http-bin/zoli" --version)" = "zoli 0.1.0" ] || fail "HTTP install version mismatch"
ok "HTTP fixture install reports 0.1.0"
kill "$server_pid" 2>/dev/null || true
server_pid=""

# --- uninstall keeps config; modified binary refuses; purge deletes
printf 'x' >> "$bin_dir/zoli"
expect_failure "modified binary uninstall refused" install_zoli --uninstall
expect_success "reinstall restores recorded binary" install_zoli --version 0.2.0 --force
mkdir -p "$zoli_home/log" "$zoli_home/cache"
printf '{}\n' > "$zoli_home/log/audit.jsonl"
expect_success "uninstall" install_zoli --uninstall
[ ! -e "$bin_dir/zoli" ] || fail "binary still present after uninstall"
ok "binary removed"
grep -q 'shims uninstall --shell bash' "$zoli_home/shim-calls.log" \
    || fail "shell shim uninstall was not attempted"
grep -q 'shims uninstall --ci' "$zoli_home/shim-calls.log" \
    || fail "CI shim uninstall was not attempted"
ok "shim uninstall attempted for shells and CI"
if [ ! -f "$zoli_home/config.json" ] || [ ! -f "$zoli_home/log/audit.jsonl" ]; then
    fail "uninstall deleted config or audit log"
fi
ok "config and audit log kept after uninstall"
expect_success "uninstall again is idempotent" install_zoli --uninstall
expect_success "purge" install_zoli --uninstall --purge
[ ! -e "$zoli_home" ] || fail "purge left Zoli home behind"
ok "purge removed Zoli home"

# --- adversarial archives and checksum files (Phase 4 heavy pass)
# Each fixture archive's SHA256SUMS matches its bytes, so refusal must
# come from the installer's own archive/version checks, not the digest.
custom_fixture() {
    # $1 = version, $2 = variant
    python3 - "$fixture" "$1" "$2" "$target" "$repo" <<'PYEOF'
import hashlib, io, os, sys, tarfile
fixture, version, variant, target, repo = sys.argv[1:6]
root = f"zoli-{version}-{target}"
out = os.path.join(fixture, f"v{version}")
os.makedirs(out, exist_ok=True)
reported = "9.9.9" if variant == "wrongver" else version
if variant == "shimfail":
    binary = f'#!/bin/sh\ncase "$1" in --version) echo "zoli {version}";; *) exit 1;; esac\n'.encode()
else:
    binary = f'#!/bin/sh\necho "zoli {reported}"\n'.encode()
license_ = open(os.path.join(repo, "LICENSE"), "rb").read()
notice = open(os.path.join(repo, "NOTICE"), "rb").read()
members = [(f"{root}/zoli", binary, tarfile.REGTYPE, ""),
           (f"{root}/LICENSE", license_, tarfile.REGTYPE, ""),
           (f"{root}/NOTICE", notice, tarfile.REGTYPE, "")]
if variant == "duplicate":
    members.append((f"{root}/zoli", b"#!/bin/sh\necho evil\n", tarfile.REGTYPE, ""))
elif variant == "missing-license":
    members = [m for m in members if not m[0].endswith("LICENSE")]
elif variant == "symlink":
    members[0] = (f"{root}/zoli", b"", tarfile.SYMTYPE, "/bin/true")
elif variant == "traversal":
    members.append(("../evil.sh", b"evil\n", tarfile.REGTYPE, ""))
elif variant == "nested":
    members.append((f"{root}/sub/evil.sh", b"evil\n", tarfile.REGTYPE, ""))
archive = os.path.join(out, f"{root}.tar.gz")
if variant == "corrupt":
    data = b"this is not a gzip archive"
else:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, payload, kind, link in members:
            info = tarfile.TarInfo(name)
            info.type = kind
            info.linkname = link
            info.mode = 0o755
            info.size = len(payload) if kind == tarfile.REGTYPE else 0
            tar.addfile(info, io.BytesIO(payload) if kind == tarfile.REGTYPE else None)
    data = buffer.getvalue()
with open(archive, "wb") as handle:
    handle.write(data)
digest = hashlib.sha256(data).hexdigest()
if variant == "dup-sums":
    sums = f"{digest}  {root}.tar.gz\n{digest}  {root}.tar.gz\n"
elif variant == "missing-sums":
    sums = f"{digest}  some-other-file.tar.gz\n"
elif variant == "malformed-sums":
    sums = f"not-a-digest  {root}.tar.gz\n"
else:
    sums = f"{digest}  {root}.tar.gz\n"
with open(os.path.join(out, "SHA256SUMS"), "w") as handle:
    handle.write(sums)
PYEOF
}
adv_bin="$work/adv-bin"
adv_home="$work/adv-home"
install_adv() {
    HOME="$home" ZOLI_INSTALL_ALLOW_INSECURE_BASE=1 \
        sh "$repo/install.sh" --base-url "file://$fixture" \
        --bin-dir "$adv_bin" --zoli-home "$adv_home" "$@"
}
expect_success "adversarial baseline install 0.1.0" install_adv --version 0.1.0
custom_fixture 0.4.0 wrongver
expect_failure "wrong-version binary in archive refused" install_adv --version 0.4.0
custom_fixture 0.5.0 duplicate
expect_failure "duplicate archive member refused" install_adv --version 0.5.0
custom_fixture 0.6.0 missing-license
expect_failure "archive missing LICENSE refused" install_adv --version 0.6.0
custom_fixture 0.7.0 symlink
expect_failure "symlinked binary member refused" install_adv --version 0.7.0
custom_fixture 0.8.0 traversal
expect_failure "traversal archive member refused" install_adv --version 0.8.0
custom_fixture 0.9.0 nested
expect_failure "nested extra archive member refused" install_adv --version 0.9.0
custom_fixture 0.10.0 corrupt
expect_failure "corrupt archive with matching checksum refused" install_adv --version 0.10.0
custom_fixture 0.11.0 dup-sums
expect_failure "duplicate SHA256SUMS entry refused" install_adv --version 0.11.0
custom_fixture 0.12.0 missing-sums
expect_failure "missing SHA256SUMS entry refused" install_adv --version 0.12.0
custom_fixture 0.13.0 malformed-sums
expect_failure "malformed SHA256SUMS entry refused" install_adv --version 0.13.0
[ "$("$adv_bin/zoli" --version)" = "zoli 0.1.0" ] \
    || fail "adversarial install replaced the baseline binary"
ok "baseline binary untouched by every adversarial archive"

# --- modified / symlinked / record-mismatched binaries refuse install
printf 'x' >> "$adv_bin/zoli"
expect_failure "modified binary install refused without --force" install_adv --version 0.2.0
expect_success "modified binary replaced with --force" install_adv --version 0.2.0 --force
expect_success "downgrade through the same checks" install_adv --version 0.1.0
mkdir -p "$work/copy-bin"
cp "$adv_bin/zoli" "$work/copy-bin/zoli"
expect_failure "identical binary at an unrecorded path refused" \
    env HOME="$home" ZOLI_INSTALL_ALLOW_INSECURE_BASE=1 sh "$repo/install.sh" \
    --base-url "file://$fixture" --bin-dir "$work/copy-bin" \
    --zoli-home "$adv_home" --version 0.2.0
rm "$adv_bin/zoli"
ln -s /bin/true "$adv_bin/zoli"
expect_failure "symlinked binary install refused" install_adv --version 0.2.0
expect_failure "symlinked binary uninstall refused" install_adv --uninstall
rm "$adv_bin/zoli"
expect_success "reinstall after symlink removal" install_adv --version 0.1.0 --force

# --- shim failure keeps the binary for retry
custom_fixture 0.14.0 shimfail
expect_success "install shim-failing fixture" \
    env HOME="$home" ZOLI_INSTALL_ALLOW_INSECURE_BASE=1 sh "$repo/install.sh" \
    --base-url "file://$fixture" --bin-dir "$work/shimfail-bin" \
    --zoli-home "$work/shimfail-home" --version 0.14.0
expect_failure "shim uninstall failure refuses uninstall" \
    env HOME="$home" sh "$repo/install.sh" --bin-dir "$work/shimfail-bin" \
    --zoli-home "$work/shimfail-home" --uninstall
[ -e "$work/shimfail-bin/zoli" ] || fail "binary removed despite shim failure"
ok "binary kept after shim uninstall failure"
expect_success "forced uninstall after shim failure" \
    env HOME="$home" sh "$repo/install.sh" --bin-dir "$work/shimfail-bin" \
    --zoli-home "$work/shimfail-home" --uninstall --force

# --- purge safety and dry-run purity
mkdir -p "$adv_home/cache" "$adv_home/log"
printf 'cached\n' > "$adv_home/cache/feed.json"
printf '{}\n' > "$adv_home/log/audit.jsonl"
printf '{}\n' > "$adv_home/config.json"
expect_success "uninstall dry run" install_adv --uninstall --dry-run
[ -e "$adv_bin/zoli" ] || fail "uninstall dry run removed the binary"
ok "uninstall dry run removed nothing"
expect_success "purge dry run" install_adv --uninstall --purge --dry-run
[ -e "$adv_home/config.json" ] || fail "purge dry run deleted the Zoli home"
ok "purge dry run deleted nothing"
expect_success "uninstall keeps cache" install_adv --uninstall
[ -f "$adv_home/cache/feed.json" ] && [ -f "$adv_home/config.json" ] \
    && [ -f "$adv_home/log/audit.jsonl" ] \
    || fail "uninstall deleted config, cache or audit log"
ok "config, cache and audit log kept after uninstall"
for dangerous in "/" "$home" "/tmp" "$home/.." "$home/.zoli/../.."; do
    expect_failure "purge of $dangerous refused" \
        env HOME="$home" sh "$repo/install.sh" --bin-dir "$adv_bin" \
        --zoli-home "$dangerous" --uninstall --purge --force
done
mkdir -p "$work/not-zoli-home"
printf 'precious\n' > "$work/not-zoli-home/keep.txt"
expect_failure "purge of a non-Zoli home refused" \
    env HOME="$home" sh "$repo/install.sh" --bin-dir "$adv_bin" \
    --zoli-home "$work/not-zoli-home" --uninstall --purge
[ -f "$work/not-zoli-home/keep.txt" ] || fail "non-Zoli home was purged"
ok "non-Zoli home preserved"
expect_failure "uninstall rejects install-only options" install_adv --uninstall --version 0.1.0

# --- base URL, feed and option validation happens before any download
for bad_base in "http://example.org/releases" "http://127.0.0.1.evil.example/releases" \
    "http://localhost.evil.example/releases" "ftp://example.org/releases" \
    "https://user:pass@example.org/releases" "https://example.org/releases?x=1"; do
    expect_failure "base $bad_base refused even with fixture opt-in" \
        env HOME="$home" ZOLI_INSTALL_ALLOW_INSECURE_BASE=1 sh "$repo/install.sh" \
        --base-url "$bad_base" --bin-dir "$work/never-bin" \
        --zoli-home "$work/never-home" --version 0.1.0
done
[ ! -e "$work/never-bin/zoli" ] || fail "refused base URL still installed"
ok "refused base URLs installed nothing"
expect_failure "http feed URL refused" install_adv --version 0.1.0 \
    --feed-url "http://feed.example.org/feed" --feed-key "$feed_key"
expect_failure "feed URL on a non-443 port refused" install_adv --version 0.1.0 \
    --feed-url "https://feed.example.org:8443/feed" --feed-key "$feed_key"
expect_failure "feed URL with credentials refused" install_adv --version 0.1.0 \
    --feed-url "https://user@feed.example.org/feed" --feed-key "$feed_key"
expect_failure "short feed key refused" install_adv --version 0.1.0 \
    --feed-url "https://feed.example.org/feed" --feed-key "AAAA"
expect_failure "non-canonical feed key refused" install_adv --version 0.1.0 \
    --feed-url "https://feed.example.org/feed" \
    --feed-key "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB="
expect_failure "force-config without feed values refused" install_adv --version 0.1.0 --force-config
expect_failure "uppercase expected checksum refused" install_adv --version 0.1.0 \
    --expected-sha256 "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
for bad_version in "1.2" "1.2.3-" "1.2.3-.x" "1.2.3-x." "v1.2.x" "1.2.3.4"; do
    expect_failure "version $bad_version refused" install_adv --version "$bad_version"
done
expect_failure "relative bin directory refused" \
    env HOME="$home" sh "$repo/install.sh" --bin-dir relative/bin \
    --zoli-home "$adv_home" --version 0.1.0
expect_failure "--prefix and --bin-dir conflict refused" \
    env HOME="$home" sh "$repo/install.sh" --prefix "$work/prefix" \
    --bin-dir "$adv_bin" --zoli-home "$adv_home" --version 0.1.0
expect_success "install via --prefix" \
    env HOME="$home" ZOLI_INSTALL_ALLOW_INSECURE_BASE=1 sh "$repo/install.sh" \
    --base-url "file://$fixture" --prefix "$work/prefix" \
    --zoli-home "$work/prefix-home" --version 0.1.0
[ "$("$work/prefix/bin/zoli" --version)" = "zoli 0.1.0" ] \
    || fail "--prefix install landed in the wrong place"
ok "--prefix installs into DIR/bin"

# --- require-config and dry-run create nothing at all
expect_failure "require-config failure installs nothing" \
    env HOME="$home" ZOLI_INSTALL_ALLOW_INSECURE_BASE=1 sh "$repo/install.sh" \
    --base-url "file://$fixture" --bin-dir "$work/req-bin" \
    --zoli-home "$work/req-home" --version 0.1.0 --require-config
[ ! -e "$work/req-bin" ] && [ ! -e "$work/req-home" ] \
    || fail "require-config failure created directories"
ok "require-config failure created nothing"
expect_success "dry run with feed config plan" \
    env HOME="$home" ZOLI_INSTALL_ALLOW_INSECURE_BASE=1 sh "$repo/install.sh" \
    --base-url "file://$fixture" --bin-dir "$work/dry-bin" \
    --zoli-home "$work/dry-home" --version 0.1.0 \
    --feed-url "https://feed.example.org/feed" --feed-key "$feed_key" --dry-run
[ ! -e "$work/dry-bin" ] && [ ! -e "$work/dry-home" ] \
    || fail "dry run created directories"
ok "dry run created no directories, config or binary"


printf 'installer tests: %d passed\n' "$passed"
