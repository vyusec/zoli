#!/bin/sh
# Phase 4 CI recipe gate, simulated locally: install zoli from a fixture
# release with the checksum-pinned installer, put CI PATH shims first on
# PATH, and prove guarded/unsupported entry points resolve through zoli
# and refuse, with doctor reporting blockers by exit code. No feed is
# contacted; doctor must therefore fail closed (exit 10).
set -eu

repo=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
zoli_bin=${ZOLI_BIN:-"$repo/target/debug/zoli"}
[ -x "$zoli_bin" ] || { printf 'FAIL: zoli binary not found: %s (build first or set ZOLI_BIN)\n' "$zoli_bin" >&2; exit 1; }
version=$("$zoli_bin" --version | awk '{print $2}')
[ -n "$version" ] || { printf 'FAIL: cannot read zoli version\n' >&2; exit 1; }

case $(uname -s):$(uname -m) in
    Linux:x86_64|Linux:amd64) target="x86_64-unknown-linux-musl" ;;
    Darwin:x86_64) target="x86_64-apple-darwin" ;;
    Darwin:arm64|Darwin:aarch64) target="aarch64-apple-darwin" ;;
    *) printf 'FAIL: unsupported host for the CI recipe gate: %s/%s\n' "$(uname -s)" "$(uname -m)" >&2; exit 1 ;;
esac

work=$(mktemp -d "${TMPDIR:-/tmp}/zoli-ci-recipe-test.XXXXXX")
trap 'rm -rf "$work"' EXIT INT TERM
passed=0
fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }
ok() { passed=$((passed + 1)); printf 'ok %d - %s\n' "$passed" "$1"; }

fixture="$work/releases"
mkdir -p "$fixture/v$version" "$work/home" "$work/project"
python3 "$repo/tools/package-release.py" --version "$version" --target "$target" \
    --binary "$zoli_bin" --out-dir "$fixture/v$version" >/dev/null
archive_sha=$(awk '{print $1}' "$fixture/v$version/SHA256SUMS")

home="$work/home"
bin_dir="$work/bin"
zoli_home="$work/zoli-home"
feed_key="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

HOME="$home" ZOLI_INSTALL_ALLOW_INSECURE_BASE=1 sh "$repo/install.sh" \
    --base-url "file://$fixture" --version "$version" \
    --expected-sha256 "$archive_sha" \
    --bin-dir "$bin_dir" --zoli-home "$zoli_home" \
    --feed-url "https://feed.example.org/feed" --feed-key "$feed_key" \
    >"$work/install.out" 2>"$work/install.err" \
    || { cat "$work/install.out" "$work/install.err" >&2; fail "installer step of the recipe"; }
ok "checksum-pinned installer installed zoli $version"

github_path="$work/github_path"
: > "$github_path"
HOME="$home" ZOLI_HOME="$zoli_home" GITHUB_PATH="$github_path" \
    "$bin_dir/zoli" shims install --ci >"$work/shims.out" 2>"$work/shims.err" \
    || { cat "$work/shims.out" "$work/shims.err" >&2; fail "shims install --ci"; }
shim_dir="$zoli_home/shims/bin"
grep -qx "$shim_dir" "$github_path" || fail "GITHUB_PATH was not appended with the shim directory"
ok "CI shims installed and appended to GITHUB_PATH"
for program in npm npx pnpm pnpx yarn bun bunx pip uv poetry pipx; do
    [ -x "$shim_dir/$program" ] || fail "missing CI shim: $program"
done
ok "every package manager has an executable CI shim"

# From here, PATH mirrors a CI job after the recipe step.
recipe_path="$shim_dir:$bin_dir:$PATH"
resolved=$(PATH="$recipe_path" command -v npm)
[ "$resolved" = "$shim_dir/npm" ] || fail "npm resolves to $resolved, not the zoli shim"
ok "npm resolves through the zoli CI shim"

run_shimmed() {
    # $1 = expected exit code, $2 = description, rest = command
    expected=$1; desc=$2; shift 2
    set +e
    (cd "$work/project" && HOME="$home" ZOLI_HOME="$zoli_home" PATH="$recipe_path" "$@") \
        >"$work/cmd.out" 2>"$work/cmd.err"
    code=$?
    set -e
    [ "$code" -eq "$expected" ] || { cat "$work/cmd.out" "$work/cmd.err" >&2; fail "$desc: exit $code, expected $expected"; }
    ok "$desc (exit $code)"
}

run_shimmed 2 "unsupported npm invocation refused by the guard" npm --version
grep -q "guarded npm" "$work/cmd.err" || fail "npm refusal did not come from zoli"
ok "npm refusal came from zoli, not the real npm"
run_shimmed 2 "unpinned pip spec refused by the guard" pip install requests
run_shimmed 3 "unsupported manager pnpm refused" pnpm install
grep -q "not implemented" "$work/cmd.err" || fail "pnpm refusal message missing"
ok "pnpm refusal is explicit"

# Doctor: config exists but no verified feed cache, so it must block.
set +e
(cd "$work/project" && HOME="$home" ZOLI_HOME="$zoli_home" PATH="$recipe_path" \
    "$bin_dir/zoli" --json doctor) >"$work/doctor.json" 2>"$work/doctor.err"
doctor_code=$?
set -e
[ "$doctor_code" -eq 10 ] || { cat "$work/doctor.json" "$work/doctor.err" >&2; fail "doctor exit $doctor_code, expected 10 without a verified feed"; }
ok "doctor exits 10 without a verified feed"
python3 - "$work/doctor.json" <<'PY' || fail "doctor JSON checks"
import json, sys
report = json.load(open(sys.argv[1]))
checks = {c["name"]: c["status"] for c in report["checks"]}
assert report["exit_code"] == 10, report
assert checks.get("config") == "ok", checks
assert checks.get("shims") == "ok", checks
assert checks.get("feed") == "fail", checks
PY
ok "doctor reports config/shims ok and feed failing closed"

# Doctor without any config also blocks.
mkdir -p "$work/empty-home" "$work/empty-zoli"
set +e
HOME="$work/empty-home" ZOLI_HOME="$work/empty-zoli" PATH="$recipe_path" \
    "$bin_dir/zoli" --json doctor >"$work/doctor2.json" 2>/dev/null
doctor2_code=$?
set -e
[ "$doctor2_code" -eq 10 ] || fail "doctor without config exit $doctor2_code, expected 10"
ok "doctor exits 10 without configuration"

printf 'ci recipe tests: %d passed\n' "$passed"
