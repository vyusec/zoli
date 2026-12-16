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

printf 'installer tests: %d passed\n' "$passed"
