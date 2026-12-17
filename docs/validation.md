# Validation evidence

Each entry records what was actually run, the results, and what the evidence does not show.

## Hosted macOS worker false-block fix — 17 December 2026

Hosted CI (push and pull_request) failed on `macos-latest` only
(Ubuntu, cargo-deny and clippy green):
`malicious_suspicious_young_and_stale_never_install` expected the
interactive suspicious-warn install to exit 0 and got exit 12, with
the benign `fixture` wheel reporting
`inspection_worker_failed_or_exceeded_resource_budget` while the
suspicious `child` wheel inspected normally. Root cause: the worker
supervisor treated a single missing sysinfo memory sample as a
budget breach and killed the worker. On macOS sysinfo enumerates
every PID and a refresh can transiently miss a just-spawned worker
(or fail when the process count grows mid-enumeration, common on a
parallel-test runner), so a healthy worker was killed and a benign
wheel false-blocked — a product bug, not a test or budget problem
(the 512 MiB / 120 s budgets were nowhere near reached). Fix:
missing samples are tolerated for at most 2 seconds; persistent
unavailability, any present over-limit sample, and the deadline
still kill fail-closed. Regression unit tests cover transient
missing, persistent missing, over-limit and deadline cases.
Local evidence: worker unit tests 3 passed; `pip_guard` 10 passed,
1 ignored. **Hosted macOS rerun is pending** — this entry does not
claim hosted green.

## Phase 4 heavy testing, usability and performance — 17 December 2026

Adversarial re-test of the installer, release workflow, CLI usability and
release-binary performance. Environment: Linux x86_64 (AMD EPYC 9D25,
1.5 shared CPUs, 8 GiB RAM), Rust/Cargo 1.98.0, Python 3.12.3, pip 24.0,
uv 0.13.17, Poetry 2.5.3, pipx 1.21.5 (throwaway venv `/tmp/zoli-tools`),
Node v24.22.1, npm 10.9.4, ShellCheck 0.12.0, actionlint 1.7.12.
Builds/tests ran sequentially with `CARGO_BUILD_JOBS=1`,
`RUST_TEST_THREADS=1` and `nice -n 15`; no hard CPU cap is claimed.
All fixtures are synthetic; installer network behaviour was exercised
only over `file://` and 127.0.0.1 HTTP. **The hosted release workflow,
macOS release builds and healthy deployed-feed acceptance were NOT
executed** — no tag was pushed and nothing was published.
`.github/workflows/release.yaml` remains local-only: the Muse GitHub
App lacks Workflows permission, so it is not on PR #1 and a human must
push it before any tag can build a release.

Installer bugs found and fixed fail-closed, each with a permanent check
in `tools/test-installer.sh` (37 → 102 checks): duplicate archive
members could smuggle a second `zoli` entry past the closed-set check,
and a missing `LICENSE`/`NOTICE` or a symlinked/device member was
accepted — the archive must now contain exactly one regular-file
`zoli`, `LICENSE` and `NOTICE`; the install record now binds binary
path as well as digest, so an identical binary at an unrecorded path
refuses; the foreign-binary guard runs before anything is created;
`--purge` refuses `/`, `$HOME`, top-level directories, paths containing
`$HOME` and any `.`/`..` component path (e.g. `$HOME/..`) even with
`--force`; non-canonical feed keys (not a 32-byte base64 encoding),
credential/query-bearing base URLs and `--force-config` without feed
values refuse before download; curl redirects are pinned to HTTPS;
install-only options on `--uninstall` refuse instead of being ignored.
New adversarial coverage also proves: wrong-version binary inside a
correctly checksummed archive, traversal/nested members, corrupt
archive with matching checksum, duplicate/missing/malformed
`SHA256SUMS` entries, modified/symlinked binary install and uninstall
refusal, downgrade through the same checks, shim-uninstall failure
keeping the binary, dry-run purity (no directories created),
`--require-config` creating nothing, remote non-HTTPS bases refused
even with the fixture opt-in (including `127.0.0.1.evil.example`
lookalikes), feed URL/key validation, `--prefix` install, and
uninstall keeping config, cache and audit log.

Release workflow review found and fixed: the musl `ldd` check rejected
statically linked binaries (`ldd` prints `statically linked`, not
`not a dynamic executable` — proven against the local static-pie
binary, where the old logic fails and the new logic passes); the macOS
x86_64 architecture grep matched the file path itself and was vacuous
— both macOS checks now anchor on the Mach-O description;
`upload-artifact`/`download-artifact` were major-tag pinned and are
now SHA-pinned (v4.6.2/v4.3.0, verified against upstream tags with
`git ls-remote`); the checksum merge silently deduplicated with
`sort -u` and now requires exactly the three ADR-001 archives plus
`install.sh`, each with a one-line `SHA256SUMS` naming its archive
(simulated locally: good merge verifies, an extra artifact directory
refuses); prerelease versions reject empty identifiers; embedded
shell is ShellCheck-clean under actionlint (the previous
`grep -q` pipe races are gone); the Linux leg runs `make
installer-test`; publishing now needs a workspace test job in the
same workflow, since the separate CI workflow cannot gate a release.
Matrix is unchanged: static x86_64 musl, macOS x86_64 cross-built on
arm64 with architecture verification, macOS arm64, no Linux arm64;
permissions stay `contents: read` with `contents: write` only on the
publish job; `workflow_dispatch` remains a dry run.

Usability pass (fresh `HOME`, documented commands run literally):
subcommand help was blank or stale — `wrap` now lists
npm/npx/pip/uv/poetry/pipx and the refusing managers,
check/inspect/scan/shims arguments are documented, `serve` no longer
claims to be a Phase 2 proxy, and the global `--ci` flag explains its
shims meaning; usage errors name the supported surface; config errors
name the config path and next step; `doctor` no longer stops at a
missing Zoli home — a fresh user sees home/config/feed/tool/shim
blockers with next steps in one run (exit 10); CI shims fail closed
with an actionable message when `zoli` is not on `PATH`. Exit codes
verified against the docs: 0 allow/warn, 1 runtime/config, 2 usage,
3 unimplemented, 10 block/doctor, 12 incomplete. README/progress
stale claims fixed.

Performance (release binary, GNU build of current code, 9,406,592
bytes; median of 5–15 runs; synthetic fixtures; shared-CPU machine,
so treat absolutes as upper bounds): two pathological costs were
found and fixed with no behaviour change. The inspection worker was
polled with a fixed 50 ms sleep, taxing every artifact ~50 ms;
backoff polling (1→50 ms, same deadline/memory checks) took a small
wheel inspect from 54.5 ms to 6.8 ms and `select` over 200
distributions from 10,318 ms to 852 ms. Doctor probed tools
sequentially (~1,215 ms; Poetry ~537 ms and pip ~360 ms dominate);
concurrent probes with deterministic order and fail-closed panic
handling measure ~1,023 ms here, bounded by the slowest tool on
less contended machines.

| Measurement | Median | Fixture |
| --- | ---: | --- |
| `--version` / `--help` startup | 2.1 / 2.2 ms | — |
| `inspect` small wheel | 6.8 ms | 900 B wheel, 1 module |
| `inspect` large wheel | 220 ms | 170,460 B wheel, 1,001 files, 3.78 MiB Python source |
| `select` 200 distributions | 852 ms | 200-wheel dependency chain, ~4.3 ms/distribution |
| `doctor` (tools on PATH) | ~1,023 ms | npm 10.9.4, pip 24.0, uv/Poetry/pipx present |
| `status`/`check`, 20,000-record feed | ~355 ms | signed synthetic publication, match and no-match alike |
| `wrap pip` vs raw pip | 1,042 ms vs 576 ms | same two-wheel hash-pinned set, offline; guard overhead ~466 ms (+81% on this small fixture, dominated by feed verification and pip probing) |

Budgets this evidence supports: startup and single-artifact inspect
are single-digit milliseconds; inspection scales with source size
(~17 MiB/s on this machine, so the 8 MiB source limit bounds a wheel
inspect to roughly half a second); selection is a few milliseconds
per distribution; feed load/verify/parse at real-feed scale
(~20k records) is ~0.36 s per invocation and is the dominant fixed
cost of guarded installs — accepted as the price of verifying the
signed feed on every run, with no analysis-result cache. The two
ignored timing tests (`large_feed_status_and_check_timing`,
`wrap_pip_overhead_versus_raw_pip`) reproduce the feed and pip
numbers; they are manual baselines, not CI gates.

| Check | Executed result |
| --- | --- |
| `make installer-test` | **102 checks passed** (was 37) |
| `make ci-recipe-test` (debug and release binaries) | **12 checks passed** each |
| Real-archive install | Existing locally packaged musl archive (`zoli-0.1.0-dev-x86_64-unknown-linux-musl.tar.gz`, SHA-256 `f73a49fe…`, built 16 December with the zig `cc` musl wrapper documented above; zig/musl-tools are not available in this environment now, so the archive was reused, not rebuilt) installed via `file://` with `--expected-sha256` and `--require-config`; `file` reports static-pie, `ldd` reports statically linked, `--version` matches, doctor exits 10 with config ok and feed failing closed |
| Deterministic packaging | `tools/package-release.py` run twice on the same binary with fixed `SOURCE_DATE_EPOCH` produced byte-identical archives |
| Shell/workflow lint | ShellCheck 0.12.0 clean on `install.sh`, `tools/test-installer.sh`, `tools/test-ci-recipe.sh`; actionlint 1.7.12 (with ShellCheck) clean on `release.yaml` and `ci.yaml`; YAML parsed; merge and verify steps simulated locally |
| Full workspace tests (real pip/uv/Poetry/pipx/npm present) | **241 passed, 0 failed, 3 ignored** (manual timing baselines), across 41 test binaries |
| Clippy `--workspace --all-targets --locked -D warnings`, `cargo fmt --all --check`, conformance `--verify` (9 families), `make deny` | All passed; `advisories ok, bans ok, licenses ok, sources ok` |

Limits of this evidence: the hosted release workflow has still never
run, so macOS builds (including the x86_64 cross-build), runner
`musl-tools`, artifact upload/download and `gh release create` are
defined, linted and locally simulated in part, but unexecuted;
`release.yaml` is local-only and not on PR #1. The musl archive
reused here predates the Phase 3 hardening commits; the current code
was measured as a GNU release build. Installer network behaviour was
not exercised against real GitHub release URLs. Performance numbers
come from one shared-CPU machine and synthetic fixtures; they are
budgets, not guarantees. Healthy deployed-feed acceptance remains
open.


## Phase 3 heavy testing and hardening — 17 December 2026

Adversarial re-test of the Python guard with real tools present. Environment: Linux x86_64, Rust/Cargo 1.98.0, Python 3.12.3, pip 24.0, Node v24.22.1, npm 10.9.4, cargo-deny 0.20.2. uv 0.13.17, Poetry 2.5.3 and pipx 1.21.5 were installed from PyPI into a throwaway venv (`/tmp/zoli-tools`, `ZOLI_TEST_TOOLS_BIN` set) — the only live-PyPI use; all package fixtures are synthetic inert wheels/tarballs on controlled local HTTPS indexes, with marker-file side-effect checks and no real exfiltration. Commands ran sequentially with `CARGO_BUILD_JOBS=1`, `RUST_TEST_THREADS=1` and `nice -n 15`; no hard CPU cap is claimed.

Bugs found by new adversarial probes and fixed fail-closed, each with a permanent regression test: (1) credential exfiltration through `requests.Session()`/`httpx.Client()` object methods was not flagged — network-object methods are now tracked (including `with ... as`, chained constructors, `sendmail`/`storbinary`); (2) shell download/decode-to-exec literals (`curl … | sh`, `wget … | bash`, `base64 … | sh`) inside `os.system`/`subprocess` produced no finding; (3) credential env names split across concatenated literals (`os.getenv('API_' + 'TOKEN')`) evaded the secret check; (4) taint stored via attributes/subscripts (`self.token`, `d['t']`) or returned from a helper function was lost; (5) dynamic-import aliases (`__import__('requests')`, `importlib.import_module('subprocess')`) did not canonicalize; (6) disguised executables/nested archives/shebang scripts behind data extensions were not magic-checked (only retained entries were), and opaque payloads inside `.dist-info` were exempted — entry-prefix magic now applies to every file; (7) `.pyw` sources were unscanned data files; (8) root `sitecustomize.py`/`usercustomize.py` startup hooks had no finding (new medium rule `ZOLI-PY-104`); (9) case-colliding paths (`Fixture/` vs `fixture/`), trailing-dot/space components and Windows reserved names were accepted although the installed path would differ on case-insensitive/Windows filesystems.

New tests: `adversarial_flow_and_content_variants_are_caught` and `disguised_opaque_content_and_dist_info_payloads_refuse` (wheel inspection, with benign lookalikes staying clean), `adversarial_wheel_corpus_never_reaches_pip` (CI-mode pip guard: session exfiltration, shell download-to-exec, base64-to-exec and executable `.pth` block with exit 10; native extension, nested archive, tampered `RECORD`, unknown extra, conflicting and unreachable transitive dependencies refuse incomplete with exit 12; degraded feed blocks, unmatched pin hash refuses, marker-inapplicable dependency installs; target never created in refusal cases), `e2e_ci_shims_doctor_install_audit_uninstall` (CI shims install → doctor feed/config/pip ok → shimmed pip install → ordered `pip_install_*` audit scopes → unsupported `pip download` refuses exit 2 → shim uninstall), and `python_index_cannot_redirect_to_unapproved_artifact_host` (index link or approved-host redirect to an unapproved artifact host refuses without contacting it).

| Check | Executed result |
| --- | --- |
| `cargo test -p zoli-inspect --locked` | **12 wheel tests passed** (2 new), plus the npm inspection suite |
| `cargo test -p zoli-cli --test pip_guard --test python_adapters` (real pip/uv/Poetry/pipx) | **10 + 8 passed**, including benign installs/imports/entry points for all four managers and the new corpus/E2E tests |
| `cargo test -p zoli-cli --test npm_guard --test npm_adhoc` (real npm) | **9 + 10 passed**: malicious/young transitive packages never install, warm-cache poisoning blocked, benign locked/ad-hoc/npx installs succeed |
| `cargo test -p zoli-cli --test registry` | **6 passed** (1 new) |
| `cargo test --workspace --locked` (real pip/uv/Poetry/pipx/npm present) | **238 passed, 0 failed, 1 ignored** (the manual timing baseline), across 41 test binaries |
| Clippy `--workspace --all-targets --locked -D warnings`, `cargo fmt --all --check`, conformance `--verify` (9 families), `make deny` | All passed; `advisories ok, bans ok, licenses ok, sources ok` |

Limits of this evidence: local findings remain *suspicious* policy — they block in CI mode and warn interactively, by design; the corpus asserts CI blocking. Lexical flow is still not an AST/import-graph proof: `getattr`-style indirection, cross-file flows and runtime-constructed names can evade it, and the feed/age/hash/selection gates are the primary install controls. Native/bytecode wheels still refuse completion. Only the tool versions above were run; no live-PyPI package install, macOS/Windows run or hosted CI was executed in this pass. Healthy deployed-feed acceptance remains open.

## Hosted CI first run for Phase 3 + Phase 4, and fixes — 16 December 2026

The first hosted CI run on the Phase 3 + Phase 4 branch failed three jobs for two reasons; rustfmt/Clippy passed. (1) `test` on Ubuntu and macOS: one test, `shims_and_doctor_cover_python_adapters`, expected doctor to report pipx `ok` whenever pipx is installed, but both runners ship pipx without uv, so doctor correctly reported `warn` ("guarded pipx also requires uv on PATH") — the test assumed the developer machine's tool mix. The test now derives the expected status from the environment the doctor subprocess actually sees (absent `skip`, supported `ok`, present-but-unsupported or pipx-without-uv `warn` with the detail naming uv), and the adapter tests skip on unsupported tool versions as well as absent tools. Doctor behavior is unchanged. (2) `cargo-deny` advisories: curve25519-dalek 5.0.0 (RUSTSEC-2026-0620), serde_json 1.0.154 (RUSTSEC-2026-0649/0650/0659) and url 2.5.8 (RUSTSEC-2026-0592) were vulnerable, and pin-project-lite 0.2.17 plus serde/serde_core/serde_derive 1.0.229 were yanked. Targeted `cargo update` moved curve25519-dalek to 5.1.0, serde_json to 1.0.157, url to 2.5.9 (with form_urlencoded 1.2.3), pin-project-lite to 0.2.19 and serde/serde_core/serde_derive to 1.0.230; no manifest constraint blocked an upgrade and no manifest changed. Pre-existing duplicate-version warnings remain, as before.

Local re-validation after the fixes (sequential, `CARGO_BUILD_JOBS=1`, `RUST_TEST_THREADS=1`, `nice -n 15`): `make deny` with cargo-deny 0.20.2 (the CI pin, installed locally) reports `advisories ok, bans ok, licenses ok, sources ok`; the doctor test passes in a simulated runner mix (pipx present, uv absent); `python_adapters` 8 passed (real uv/Poetry/pipx absent locally, so the tool tests skip-pass); full workspace **233 passed, 0 failed, 1 ignored**; `cargo fmt --all --check` and Clippy `--workspace --all-targets --locked -D warnings` clean. The hosted rerun is pending push of these fixes — hosted green is not claimed here.

## Phase 4 install/CI — 16 December 2026

Phase 4 adds the release matrix workflow (`.github/workflows/release.yaml`: `vX.Y.Z` tag builds and publishes, `workflow_dispatch` is a dry run; exactly the ADR-001 targets — static `x86_64-unknown-linux-musl`, `x86_64-apple-darwin`, `aarch64-apple-darwin`, no Linux arm64), deterministic packaging (`tools/package-release.py`, fixed uid/gid/mode/mtime, closed member set, binary `--version` verified), a POSIX checksum-pinned installer (`install.sh`) with uninstall, and the GitHub Actions recipe in [install.md](install.md). Release versions are embedded at build time via `ZOLI_RELEASE_VERSION`; the installer refuses a binary whose `--version` does not match its archive. No release signature exists yet; checksum pinning is the gate, signing is Phase 5 work. The repository carries no deployed feed endpoint/key, so the installer writes config only from explicit operator `--feed-url`/`--feed-key` values and never overwrites an existing config without `--force-config` (with backup).

Environment: Linux x86_64 (Ubuntu 24.04), Rust/Cargo 1.98.0 (pinned toolchain; `x86_64-unknown-linux-musl` target added with rustup). `musl-tools` could not be installed through apt in this environment, so ring's C compilation used a local zig 0.14.1 `cc -target x86_64-linux-musl` wrapper; the hosted workflow installs `musl-tools` on the runner instead. Commands ran sequentially with `CARGO_BUILD_JOBS=1`, `RUST_TEST_THREADS=1` and `nice -n 15`; no hard CPU cap is claimed. No new Rust dependency was added.

| Check | Result |
| --- | --- |
| `make package VERSION=0.1.0-dev TARGET=x86_64-unknown-linux-musl` | Release build finished in 6m39s; binary 9,410,704 bytes, `file` reports ELF x86-64 `static-pie linked`, stripped; `ldd` reports `statically linked`; `--version` reports `zoli 0.1.0-dev` |
| Packaged archive | `dist/zoli-0.1.0-dev-x86_64-unknown-linux-musl.tar.gz`, 4,093,169 bytes, SHA-256 `f73a49fea3635db251806a026e527ddfb4a9714a2cfbfb1734808a601ad0ea07`, recorded in `dist/SHA256SUMS`; packaging the same inputs twice produced identical archive bytes |
| Real-archive installer run (local `file://` fixture, `--expected-sha256` pinned) | Installed, wrote mode-0600 config, `--version` matched, `doctor --json` exited 10 with config ok and feed failing closed (no verified cache); uninstall removed the binary and kept the config |
| `make installer-test` | **37 checks passed**: dry run, missing/`latest` version refusal, unsupported platform, insecure-base refusal, `--require-config`, install/reinstall/upgrade, config keep/force-with-backup, tampered archive and wrong pinned checksum refusal with the previous binary untouched, unexpected archive member refusal, foreign binary preservation, local HTTP fixture install, modified-binary uninstall refusal, shim uninstall attempts, keep-vs-purge |
| `make ci-recipe-test` (debug binary and musl release binary) | **12 checks passed** each: checksum-pinned fixture install, CI shims for every manager appended to `GITHUB_PATH`, npm resolving through the shim, unsupported npm invocation and unpinned pip spec refused (exit 2), pnpm refused (exit 3), doctor exit 10 without a verified feed and without configuration |
| Shell/workflow lint | `sh -n` and ShellCheck 0.10.0 clean on `install.sh` and both test scripts; actionlint 1.7.7 clean on `release.yaml` and `ci.yaml`; workflow YAML parsed and embedded bash blocks syntax-checked |
| Rust gates | `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, fixture conformance verification, and the full workspace test suite (234 tests listed) all passed. `cargo-deny` is not installed in this environment, so `make ci`'s deny step was not run; no dependency changed |

Limits of this evidence: the hosted release workflow has never run — no tag was pushed and no release published — so the macOS release builds (including the x86_64 cross-build on an arm64 runner), the runner-side `musl-tools` build, artifact merge and `gh release create` steps are defined and linted but unexecuted. The local musl binary was compiled with zig's musl headers rather than the runner's `musl-tools`. Installer network behaviour was exercised only against `file://` and 127.0.0.1 HTTP fixtures, not the real GitHub release URLs. Healthy deployed-feed acceptance from earlier phases remains open; doctor correctly blocks without it.

## Phase 3 adapters milestone — 16 December 2026

This closes milestone 5 of the [five-part Phase 3 acceptance checklist](phase3-python.md#acceptance-milestones): **100% of that checklist** in total, completing Phase 3 locally. It adds guarded uv (`uv pip install -r requirements.txt`), Poetry (`poetry install --no-root` from a lock, via a private staging copy whose only source is a loopback index serving the approved wheelhouse, with the lock content-hash recomputed by `zoli-pms::poetry`) and pipx (`pipx install name==version -r requirements.txt`, uv backend only) adapters reusing the pip guard core, plus `uv`/`poetry`/`pipx` shell/CI shims and doctor checks. Phase 4 and healthy deployed-feed acceptance remain open.

Environment: Linux x86_64, Rust/Cargo 1.98.0 (pinned toolchain), Python 3.12.3. uv 0.13.16, Poetry 2.5.3 and pipx 1.21.5 were installed into a throwaway venv outside the repository (`pip install uv poetry pipx`; exact versions above) and put on PATH for the real-tool tests; they are not repository dependencies, and the tests skip cleanly when a tool is absent. Commands ran sequentially with `CARGO_BUILD_JOBS=1`, `RUST_TEST_THREADS=1` and `nice -n 15`; no hard CPU cap is claimed. One new dependency: `toml` 0.9 (MIT/Apache-2.0) for Poetry pyproject/lock parsing in `zoli-pms`. No live PyPI was contacted for package installs (the throwaway tool venv installation itself used PyPI); package fixtures are synthetic wheels on a controlled local HTTPS PEP 691 index.

| Check | Executed result |
| --- | --- |
| `cargo test -p zoli-cli --test python_adapters` (real uv/Poetry/pipx on PATH) | **8 passed**: uv installs the approved wheelhouse to `--target` and into a venv and imports, with evil `uv.toml`/`pyproject.toml`/`UV_*` environment, warm cache and pre-installed same-version bytes unable to redirect, uv making no index requests, and exact audit scopes; uv failure status/output preserved and audited; `uv sync`/`tool`, specs, extra-index and unapproved index refuse as usage errors; malicious feed, younger-than-24h, yanked, relisted and changed-requirements cases never install. pipx installs the approved app (entry point runs, dependency in the app venv) despite evil backend/cache/index environment, with no index requests by pipx; unpinned/`--pip-args`/pip-backend/`run` refusals and a malicious verdict create no venv or entry point. Poetry installs locked main+dev groups by default (optional extra package excluded) and `--only main -E plug` into a second venv, despite evil cache/config/repository environment, with Poetry making no requests to the approved index; root install, other commands, `--dry-run` and git-sourced locks refuse, and malicious verdict / lock changed during acquisition install nothing. CI shims for `uv`/`poetry`/`pipx` are written and `doctor --json` reports each tool ok |
| `cargo test -p zoli-pms --lib` | **9 passed**, including Poetry lock/pyproject parsing, staging source rewrite, and content-hash agreement with a fixture generated by Poetry 2.5.3 |
| `cargo test -p zoli-cli --test pip_guard` | **8 passed** after generalising the pip guard core for the adapters (no behaviour change) |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | Passed |
| `cargo fmt --all --check` and `python3 tools/generate-conformance.py --verify` | Passed (9 fixture families consistent) |
| `cargo test --workspace --locked` (tools on PATH) | **233 passed, 0 failed, 1 ignored** (the manual timing baseline), including real-npm, real-pip and real-uv/Poetry/pipx suites |

Limits of this evidence: wheels, the index and the Poetry project/lock are synthetic/controlled-local fixtures; no live PyPI package install, real-world lockfile corpus, hosted CI, macOS/Windows run, authenticated private index or `make ci` dependency-policy step (cargo-deny is not installed here) was executed in this pass. Supported ranges are uv 0.8–0.13, Poetry 2.x and pipx 1.7–1.x by policy, but only uv 0.13.16, Poetry 2.5.3 and pipx 1.21.5 were run. `uv sync`/`uv.lock`, Poetry root-package builds and pipx's pip backend are refused, not guarded. Native/bytecode wheels still refuse completion during inspection. The final recheck narrows but cannot eliminate the race between recheck and tool start against a hostile local writer, matching the npm/pip guards' stated boundary; pipx byte origin relies on the 0700 private wheelhouse because `--require-hashes` cannot pass through pipx name determination.

## Phase 3 guarded pip milestone — 16 December 2026

This closes milestone 4 of the [five-part Phase 3 acceptance checklist](phase3-python.md#acceptance-milestones): **80% of that checklist** in total. It adds PEP 691 JSON simple-index listing (yanked state and `upload-time` publish-age evidence, with PEP 503 HTML as no-age-evidence) to `zoli-proxy::python`, an `Accept`-header variant of the approved HTTPS transport, and `zoli wrap pip -- install -r requirements.txt`: complete hash-pinned assessment (acquisition, inspection, feed, age, selection for pip's probed interpreter target), an invocation-private approved wheelhouse, a final input/config/feed/index/wheelhouse recheck, and real pip execution offline with sanitised environment/config and preserved output/status. `pip` joins the shell/CI shims and `doctor`. uv/poetry/pipx followed in milestone 5; Phase 4 remains open.

Environment: Linux x86_64, Rust/Cargo 1.98.0 (pinned toolchain), Python 3.12.3, pip 24.0. Commands ran sequentially with `CARGO_BUILD_JOBS=1`, `RUST_TEST_THREADS=1` and `nice -n 15`; no hard CPU cap is claimed. No new dependency was added and no live PyPI was contacted.

| Check | Executed result |
| --- | --- |
| `cargo test -p zoli-cli --test pip_guard` | **8 passed** (real pip): approved wheelhouse installs to `--target` and imports, with pip making no network requests and exact audit scopes; warm pip cache, evil `PIP_*`/pip.conf/find-links, pre-installed same-version bytes and `PYTHONPATH` sitecustomize cannot redirect or execute; malicious feed, CI-suspicious, younger-than-24h, missing upload-time and stale feed (zero index requests) never install, while interactive suspicious warns and installs; relisted digest, yanked file, replaced bytes behind the advertised digest and sdist pin refuse; requirements or feed changed during acquisition abort before pip; unpinned/unsupported inputs refuse as usage errors and a missing transitive dependency is incomplete (12), all without creating the target; pip failure status/output preserved and audited; a real venv's pip installs into its own environment and imports |
| `cargo test -p zoli-proxy` | **10 passed** (2 new): PEP 691 JSON listing carries yanked/upload-time and refuses malformed API versions; HTML listing carries no upload-time evidence |
| `cargo test -p zoli-cli --test shell_doctor --test cli --test selection --test wheel_inspect` | Passed, including the new `pip` CI shim and doctor pip check |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | Passed after fixing lints in the new code |
| `cargo fmt --all --check` and `python3 tools/generate-conformance.py --verify` | Passed (9 fixture families consistent) |
| `cargo test --workspace --locked` | **219 passed, 0 failed, 1 ignored** (the manual timing baseline), including the real-npm guard/ad-hoc and real-pip suites |

Limits of this evidence: wheels and the index are synthetic/controlled-local HTTPS fixtures; no live PyPI download, real-world wheel corpus, hosted CI, macOS/Windows run, authenticated private index or `make ci` dependency-policy step (cargo-deny is not installed here) was executed in this pass. Supported pip majors are 23–26 by policy, but only pip 24.0 was run. Native/bytecode wheels still refuse completion during inspection, so platform wheels with compiled extensions are incomplete by design until a later gate decides otherwise. The final recheck narrows but cannot eliminate the race between recheck and pip start against a hostile local writer, matching the npm guard's stated boundary.

## Phase 3 selection milestone — 16 December 2026

This closes milestone 3 of the [five-part Phase 3 acceptance checklist](phase3-python.md#acceptance-milestones): **60% of that checklist** in total, not a claim of Python installation protection. It adds PEP 440 version/specifier semantics for selection (`zoli-intel::pep440`, separate from Go feed matching), PEP 508 requirement and marker parsing/evaluation, extras propagation, target tag/`Requires-Python` agreement and complete-selection accounting (`zoli-pms::selection`), `Requires-Python` recording plus PEP 440-equivalent `METADATA` version agreement in wheel inspection, and the audited `zoli select` CLI over local wheels with optional strict requirements-pin cross-checks. Guarded pip, uv/poetry/pipx and Phase 4 remain open.

Environment: Linux x86_64, Rust/Cargo 1.98.0 (pinned toolchain). Commands ran sequentially with `CARGO_BUILD_JOBS=1`, `RUST_TEST_THREADS=1` and `nice -n 15`; `systemd-run --user` was unavailable on this machine (no user bus), so no hard CPU cap is claimed. No new dependency was added.

| Check | Executed result |
| --- | --- |
| `cargo test -p zoli-intel --lib pep440` | **4 passed**: PEP 440 ordering chain from the specification, equivalence, malformed-version refusal, specifier semantics (prefix, compatible release, ordered-boundary and prerelease rules) and malformed-specifier refusal |
| `cargo test -p zoli-pms --test selection` | **13 passed**: complete transitive selection with marker skips recorded, missing/extra/conflicting/duplicate refusal, transitive extras propagation and unknown/undeclared extras, URL-requirement refusal without credential leakage, marker truth table and unsupported marker refusal, requirement forms, wheel-tag compatibility matrix including manylinux/macosx floors, `Requires-Python` refusal, prerelease policy, cycles/self-dependencies, missing metadata/invalid target, version equivalence and resource bounds |
| `cargo test -p zoli-inspect --test wheel` | **10 passed** (1 new): `Requires-Python` recorded, `1.0.0` metadata accepted for a `1.0` identity, local-version mismatch and duplicate `Requires-Python` refused, plus the milestone 2 wheel suite |
| `cargo test -p zoli-cli --test selection` | **2 passed**: `zoli select` proves a complete selection with extras and requirements pins, exact audit agreement, extra-distribution and missing-dependency incompleteness (exit 12), pinned-hash mismatch (12) and source-distribution usage refusal (2) |
| `cargo clippy -p zoli-intel -p zoli-pms -p zoli-inspect -p zoli-cli --all-targets --locked -- -D warnings` | Passed after fixing two lints in the new code |
| `cargo fmt --all` | Applied; formatting is clean |
| `cargo test --workspace --locked` | **207 passed, 0 failed, 1 ignored** (the manual timing baseline; 208 listed tests), including the real-npm guard and ad-hoc suites |

Limits of this evidence: all wheels, metadata and targets are synthetic fixtures; no live PyPI download, real-world wheel corpus, hosted CI, macOS run, real pip execution or `make ci` (which also needs Go fixture provenance and cargo-deny) was executed in this pass. Tag compatibility is a documented fail-closed subset of `packaging.tags`, not a proof against every platform tag family; unknown families require exact platform-tag listing. Selection proves accounting over the supplied pinned set only — it does not resolve from an index, check the feed, or authorize installation.

## Phase 3 wheel milestone — 16 December 2026

This closes milestone 2 of the [five-part Phase 3 acceptance checklist](phase3-python.md#acceptance-milestones): **40% of that checklist** in total, not a claim of Python installation protection. It adds approved-index wheel acquisition with pinned SHA-256 verification, exact wheel metadata identity, bounded ZIP/`RECORD` inspection and explicit lexical Python flow rules, wired into `zoli inspect` for PyPI wheels. Guarded pip, uv/poetry/pipx and Phase 4 remain open.

Environment: Linux x86_64, Rust/Cargo 1.98.0 (pinned toolchain, installed for this run), Node v24.22.1, npm 10.9.4. Commands ran sequentially with `CARGO_BUILD_JOBS=1`, `RUST_TEST_THREADS=1` and `nice -n 15`; `systemd-run --user` was unavailable on this machine (no user bus), so no hard CPU cap is claimed. No new dependency was added: the ZIP reader is hand-rolled on the existing `flate2`, and `sha2`/`hex` were already in the workspace lockfile.

| Check | Executed result |
| --- | --- |
| `cargo test -p zoli-inspect --test wheel` | **9 passed**: benign wheel with exact metadata/entry points, Python flow rules with located evidence and no source-value leakage, benign Python, filename/`METADATA`/`WHEEL` identity mismatches, `RECORD` tampering/missing/extra rows, traversal/absolute/duplicate/symlink/encrypted/unsupported-compression/truncated/trailing-data ZIP refusals, native/bytecode/script/nested-archive coverage gaps, executable `.pth` finding, zip-bomb ratio and resource limits, data-descriptor verification |
| `cargo test -p zoli-proxy` | **8 passed** (4 new): SHA-256 pin matching, exact hash-bound simple-index link selection including yanked/wrong-hash/absent refusals, unapproved index and URL-credential refusal, host-scoped netrc credentials |
| `cargo test -p zoli-cli --test wheel_inspect --test registry` | **6 passed** (2 new): CLI wheel inspection through the worker with warn/CI-block policy, exact audit agreement, wrong-pin runtime error and source-distribution usage refusal; controlled-HTTPS acquisition from an approved index to an approved artifact host, with wrong-pin, oversized-body and unapproved-origin refusals |
| `cargo clippy -p zoli-inspect -p zoli-proxy -p zoli-cli --all-targets --locked -- -D warnings` | Passed after fixing two lints in the new code |
| `cargo fmt --all` | Applied; formatting is clean |
| `cargo test --workspace --locked` | **187 passed, 0 failed, 1 ignored** (the manual timing baseline), including the real-npm guard and ad-hoc suites on this machine's Node/npm |

Limits of this evidence: all wheels and indexes are synthetic or controlled-local fixtures; no live PyPI download, real-world wheel corpus, hosted CI, macOS run or `make ci` (which also needs Go fixture provenance and cargo-deny) was executed in this pass. Python analysis is bounded lexical flow, not an AST or import graph, and native/bytecode content refuses completion, so many real platform wheels will be incomplete by design until a later gate decides otherwise.

## Phase 2 completion — 20 November 2026

Phase 2's supported npm guard was completed and validated locally on Linux x86_64. The environment was Rust/Cargo 1.98.0, Node v22.23.1, npm 10.9.8 and Docker 29.9.1. Heavy commands ran sequentially through the approved 50%-of-one-core cgroup quota with one compiler/test worker and low scheduling priority.

| Check | Executed result |
| --- | --- |
| `make ci` | Passed formatting, generated fixture provenance, Clippy `-D warnings`, cargo-deny 0.20.2, locked build and the full workspace test suite |
| Workspace tests | **172 passed, 0 failed, 1 ignored** (the manual timing baseline) using `--test-threads=1` |
| Locked npm guard | **10 passed**, including the original nine and a new bundled-dependency age-inheritance case |
| Ad-hoc npm/npx | **9 passed**: metadata-only resolution, exact direct spec, approval then offline install, malicious/young refusal without project mutation, npx execution/exit status, warm-cache independence, nested-shim passthrough, unapproved scoped routes and option/source refusals |
| Shell and doctor | **7 `zoli-shell` unit tests and 5 process tests passed**: idempotent bash install, backups, marker safety, fish conf.d, CI shims, `$GITHUB_PATH`, healthy/stale/missing-config doctor behavior |
| CLI surface | **6 passed**: unsupported managers still exit 3 without starting them; an unconfigured guarded npm install exits before npm starts |
| `make npm-guard-container` | **19 passed** (10 guard + 9 ad-hoc/npx) as uid 65534, no external network, read-only root, dropped capabilities, no-new-privileges, bounded memory/pids and a private writable tmpfs |
| Hosted CI | **Green** for `00eb581` ([run](https://github.com/vyusec/zoli/actions/runs/44621477457)): rustfmt/Clippy, cargo-deny, Ubuntu tests plus the Docker gate, and macOS tests all passed |

### Implemented behavior

- `zoli wrap npm -- ci` retains the locked preflight, 24-hour age floor, quarantine, private cache, final input/feed reload and preserved npm output/status.
- `zoli wrap npm -- install [spec…]` creates a temporary manifest, resolves metadata with `--package-lock-only --ignore-scripts`, validates every configured registry route, assesses the exact resolved tree, writes the approved `package.json`/`package-lock.json`, then runs npm offline from an invocation-private cache. Resolution metadata and approved artifacts use different temporary caches. Unsupported sources, workspaces, `npm-shrinkwrap.json` edits and operational overrides refuse.
- `zoli wrap npx -- <spec> [args]` follows the same resolution/assessment/offline-install path and executes only the package's declared executable. Exit status and stdio are preserved. Nested shim calls pass through when `ZOLI_WRAPPED=1`, matching the documented nested-invocation behavior.
- Bundled dependencies are inspected inside the containing archive and inherit its registry publication time and integrity; they are not fetched or age-checked as independent registry artifacts. The report records `age_evidence` as `registry_publication` or `bundling_parent:<path>`.
- `zoli shims install|uninstall --shell bash|zsh|fish` edits only a marked block or a dedicated fish file, backs up before changes and refuses unbalanced markers. `--ci` writes one executable shim per manager and can append the directory to `$GITHUB_PATH`.
- `zoli doctor` reports feed verification/freshness, configuration and permissions, audit state, npm 10, shim/PATH state and the current npm project inventory; blocking findings exit 10.

### Limits of this evidence

No healthy deployed feed was available: the configured quick-tunnel hostname did not resolve on 20 November. The live Rust/Go/hosted comparison and healthy-source acceptance therefore remain open. Hosted Linux/macOS CI was observed green for the implementation; macOS coverage is test-process coverage, not release packaging. This pass did not test `serve`, pnpm/yarn/bun, workspaces, source distributions, representative real-world projects, runtime sandboxing or nested installer protection. Static fixture success is not malware-detection accuracy evidence.

## Expanded Python testing — 30 October 2026

The [detailed report](phase3-test-report.md) maps the approved low/high-level plan to test files, fixes, independent standards differences and remaining limits. This pass adds **51 named Rust tests**, **four top-level Go tests** and **100,000 fixed-seed comparison/constraint cases**.

`make ci` passed with **145 tests passing, zero failures, one intentionally ignored manual timing test**. Formatting, nine-family provenance verification, workspace Clippy with `-D warnings`, dependency policy and locked build all passed. The suite includes all nine real npm guard regressions and the new Python CLI/audit/concurrency tests. Focused test runs are included in this total, not additional passes to add again.

The new corpus contains 25,000 seeded comparisons and 75,000 seeded constraints (seed `0x5a4f4c493033`), plus 29,973 explicit constraint cases, 6,084 explicit comparisons, 66 exact-response queries and 47 signed feed/update cases. Five new signed PyPI snapshots exercise Go publication through Rust cache/query/policy/CLI and durable audit. The first seeded run found five Rust/Go disagreements; correcting point-interval endpoint storage removes all five. Requirements regressions also fixed silently ignored encoding directives and Unicode whitespace normalization.

`make cache-conformance INTEL_FEED=../intel-feed` passed: all nine fixture families and provenance reproduce byte-for-byte, and Go `client.Load` authenticates **21 Rust-written caches**. Local Markdown validation checked 107 links/anchors in 12 changed files.

`python3 tools/test-phase3-mutations.py --output /tmp/zoli-expanded-tests-20261030/mutations` caught all four injected faults by assertion failures. The final runner uses separate temporary source and build directories, copies only external dependency artifacts, and verifies that the workspace CLI binary's SHA-256 is unchanged. The initial shared-target runner contaminated cached CLI output; the full suite detected it, affected workspace artifacts were cleaned/rebuilt, and the final `make ci` above and isolated mutation rerun both passed. Temporary mutation directories were removed. Source files were never mutated by these controls.

The feed's `go test -p=1 -count=1 -json ./internal/model ./internal/api ./pkg/client` passed **23 top-level tests, 47 including subtests, no failures or skips**. Existing 82 inventoried Go/build inputs are unchanged; one new model test file is added. No feed runtime/schema/deployment changed, so database/race/container suites were not repeated.

Independent PyPA `packaging` 25.0 checks assert eight representative differences and report 2,538 differing comparisons out of 31,084 and 30,227 differing constraint results out of 104,973. These counts include syntax/limit/prerelease-policy differences and do not count distinct bugs. In particular, repeated exclusions can restore excluded versions in the pinned Go library; that remains an explicit reference defect, not a standards-compliance success.

All heavy work ran sequentially through `systemd-run --user --scope --quiet -p CPUQuota=50% -p CPUWeight=10 nice -n 15`, with `CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1 GOMAXPROCS=1 MAKEFLAGS=-j1`. Tools: Rust/Cargo 1.98.0, Go 1.26.10-X:nodwarf5, Node 22.23.1, npm 10.9.8, packaging 25.0. Logs: `/tmp/zoli-expanded-tests-20261030/`. No hosted CI, push, live service acceptance, wheel inspection or Python installation protection is claimed.

## Phase 3 matching and input milestone — 30 October 2026

This closes milestone 1 of the [five-part Phase 3 acceptance checklist](phase3-python.md#acceptance-milestones): **20% of that checklist**, not 20% of estimated effort or a claim of Python installation protection. It adds Go-compatible PyPI constraint matching, a hardened pinned-input contract, and explicit bounds/refusal tests. Python wheel inspection, dependency resolution, pip enforcement and the other adapters remain open.

All heavy commands ran sequentially through `systemd-run --user --scope --quiet -p CPUQuota=50% -p CPUWeight=10 nice -n 15`, with `CARGO_BUILD_JOBS=1`, `RUST_TEST_THREADS=1`, `GOMAXPROCS=1` and `MAKEFLAGS=-j1` for the final quality gate. No Docker or Go database/race suite was repeated; the npm guard implementation and feed service code are unchanged.

| Check | Executed result |
| --- | --- |
| `make ci` | Passed rustfmt, eight-family provenance verification, workspace Clippy with `-D warnings`, cargo-deny, locked workspace build and **94 passing tests**; zero failures, one manual timing test intentionally ignored |
| Go-generated PyPI oracle | **29,488 constraint/version cases**, including exclusions, two/three-way intersections, wildcards, epochs, local/post/dev/prerelease behavior and malformed syntax; all results/error categories agree |
| Full query corpus | **66 byte-exact responses** against `api.QueryAt`, including 30 PyPI cases; existing npm encoding/matching/cache cases also pass |
| `cargo test -p zoli-intel --tests --locked` | 22 tests pass, including 6,084 concrete comparisons, three new resource-limit tests, signed snapshot/delta, cache recovery/concurrency, JSON and wire regressions |
| `cargo test -p zoli-pms --offline` | 16 tests pass, including five new input regression tests plus existing requirements and npm inventory checks; lockfile change adds the already-resolved regex dependency to this crate only |
| `cargo test -p zoli-cli --test pypi --locked` | Six process tests pass: constraints, policy/CI behavior, artifact scope/withdrawal, resource refusal, exact audit/report agreement and audit failure |
| `cargo test -p zoli-cli --test assessment --test cli --test npm_guard --locked` | 22 tests pass, including all nine real npm guard cases and existing assessment/CLI behavior |
| `cargo test -p zoli-policy --test assessment --locked` | Five policy regressions pass |
| Targeted Clippy | `cargo clippy -p zoli-intel -p zoli-pms -p zoli-cli -p zoli-policy --all-targets --locked -- -D warnings` passes |
| Oracle reproduction | `python3 tools/generate-conformance.py --intel-feed ../intel-feed --check` reproduces all eight families and provenance exactly; `--verify` passes |

The selected runs contain **71 distinct passing tests**; these are included in the final workspace gate, not additional tests to add to its count. The conformance target was rerun after expanding the generated matrix from two-way to three-way intersections. Initial mismatches exposed Go conjunction syntax and overflow-boundary reconstruction; the port follows the reference. A manual CLI expectation for `<2!0` was corrected against the Go oracle, and the epoch behavior is documented as a compatibility limitation.

Hardening checks cover exact byte/component/term ceilings, oversized work after an otherwise matching affected entry, malformed Unicode/control characters, duplicate normalized names, invalid hashes/options/includes, comments and line continuations, redacted diagnostics, invalid UTF-8 and regular-file requirements. `complete_pins()` refuses partial input inventories. This accessor is not proof of transitive dependency completeness and does not authorize an installer. Hostile concurrent filesystem mutation needs the future installer’s input snapshot/recheck contract.

Code responsibilities are separated between concrete comparison, constraint intervals, feed query/error propagation and strict pip input grammar. The [developer guide and reference differences](phase3-python.md#matching-contract-and-developer-guide) explain why the pinned Go behavior must not be presented as full PEP 440/pip equivalence. Finite fixture coverage does not establish exhaustive semantic proof or detection accuracy.

Environment: Linux x86_64; Rust 1.98.0 (`88d9e12ae`), Cargo 1.98.0 (`797e8a9bc`), Go 1.26.10-X:nodwarf5, Node 22.23.1, npm 10.9.8. Logs and the machine-readable count are under `/tmp/zoli-phase3-milestone1-20261030`, including `ci.log`, `conformance-final.log`, `requirements.log`, `cli-pypi-final.log`, `npm-regressions.log`, `policy-regressions.log`, `clippy.log`, `oracle-reproduction.log` and `validation-summary.json`.

No new hosted CI, deployment, real pip execution, wheel analysis or Ratatui implementation is claimed by this milestone.

## Phase 3 kickoff — 30 October 2026

The user authorized starting Phase 3 and requested low CPU usage. This supersedes the earlier development hold, while healthy deployment and remaining Phase 2 acceptance gates stay open. The first slice adds PyPI feed-only checks, concrete version comparison and a strict nonexecuting pip requirements reader. Python installation is not enabled.

All compute-heavy commands ran sequentially through `systemd-run --user --scope --quiet -p CPUQuota=50% -p CPUWeight=10 nice -n 15`, with `CARGO_BUILD_JOBS=1`, `RUST_TEST_THREADS=1` and `GOMAXPROCS=1`. The quota applies to the entire subprocess tree and limits it to half of one CPU core. Go generation also uses `-p=1`. No Docker, full workspace suite, database/race suite, live registry install or dependency upgrade was run in this kickoff.

| Check | Result |
| --- | --- |
| `cargo test -p zoli-intel --test conformance --locked` | 7 tests passed: **6,084 PyPI comparisons**, 51 exact-response queries (15 new PyPI cases), existing npm semantics, record/identity encoding and signed-cache checks |
| Final query recheck | `query_bytes_match_go` passed after adding refusal for unsupported event boundaries |
| `cargo test -p zoli-pms --lib --locked` | 6 tests passed, including 3 requirements-reader tests: normalized pins/multiple hashes, explicit unsupported input gaps, duplicate/continuation/budget rejection |
| CLI regression selection | Existing `--test assessment --test cli`: 8 assessment and 5 CLI tests passed |
| `cargo test -p zoli-cli --test pypi --locked` | 3 tests passed: normalization/event boundaries/withdrawal, hash-scoped versus package-wide findings, unsupported work/stale evidence refusal |
| `cargo test -p zoli-policy --test assessment --locked` | 5 tests passed, including explicit PyPI coverage, missing mode/source rejection and existing freshness/suspicion rules |
| Targeted Clippy | `cargo clippy -p zoli-intel -p zoli-pms -p zoli-policy -p zoli-cli --all-targets --locked -- -D warnings` passed; final requirements-only change rechecked with `-p zoli-pms` |
| Oracle reproduction | `python3 tools/generate-conformance.py --intel-feed ../intel-feed --check` reproduces all **7 families** and provenance exactly; `--verify` passes |
| Hygiene | rustfmt, `git diff --check`, Python wrapper syntax and local documentation links checked |

There are **34 distinct passing focused tests**, with no skips in those selected targets. This is not a new full-workspace or hosted CI result. Initial PyPI CLI tests exposed the npm-only coverage check in policy; the supported ecosystem set now includes PyPI, and tests still require valid coverage mode and fresh sources. Synthetic signed test publications explicitly declare both ecosystems.

The comparator follows the pinned Go implementation, including epoch bounds and local-label ordering. Arbitrary PyPI constraint strings and malformed event boundaries refuse the query instead of emitting a different verdict. A different SHA-256 can exclude only an artifact-scoped claim; it cannot erase a package/version-wide finding. Passing feed-only checks never authorize installation. The pip reader is an adapter library component; it neither resolves transitives nor inspects/installs wheels.

Environment remains Linux x86_64, Rust/Cargo 1.98.0 and Go 1.26.10-X:nodwarf5. No Python runtime is required for the new Rust comparison/reader. Logs are under `/tmp/zoli-phase3-20261030`: `conformance.log`, `focused.log`, `pypi-final.log`, `requirements-final.log` and `reproduce.log`. See [Phase 3 work and gates](phase3-python.md). Remaining work includes constraint parity, wheel acquisition/inspection/dependency completeness, real pip cache/relisting enforcement and the other Python adapters.

## Foundation hardening — 30 October 2026

This pass hardens Phase 1/2 in both local workspaces and implements the user-requested npm guard with a **24-hour minimum publish age**. Phase 3 remains on hold. No production service, signing key or live database was changed; these are local working-tree results, not a hosted CI or homelab deployment claim.

Environment: Linux x86_64, Rust/Cargo 1.98.0, Go 1.26.10-X:nodwarf5, Node v22.23.1, npm 10.9.8, PostgreSQL 18.6, Docker 29.9.1. Existing uncommitted work is retained.

| Check | Executed result |
| --- | --- |
| `CARGO_BUILD_JOBS=2 make ci cache-conformance` | Passed formatting, generated provenance, Clippy `-D warnings`, cargo-deny, build, **74 tests**, and exact fixture reproduction; one manual timing test intentionally ignored |
| Cross-language oracle | 36 fixed-clock query cases including exact one-hour/five-minute and nanosecond boundaries; missing sources degrade; both clients reject same-sequence equivocation; Go authenticates all 16 Rust-written caches |
| Inventory refusal | Invalid declaration maps/specs reject; workspace declarations remain explicit gaps even without link entries |
| `make npm-cache-probe` | Negative control: unguarded offline npm executes a cached transitive hook with its registry stopped and proxy addresses unreachable; [saved result](../testdata/benchmarks/phase2-warm-cache-linux.json) |
| Real npm guard suite | **9 passed**: direct/transitive approval, cold/private-cache installation, populated user-cache malicious block, scoped alias/shrinkwrap/private auth, young version refusal, metadata/archive digest mismatch, changed project/feed, audit/config failures, preserved stdout/stderr/exit status and ignore-scripts |
| Age boundary unit check | Exactly 24 hours passes the age gate; one nanosecond younger, future and missing timestamps block |
| `CARGO_BUILD_JOBS=2 make npm-guard-container` | The same **9 tests passed** as uid 65534, no external network or host mounts, read-only root, dropped capabilities, no-new-privileges, bounded memory/pids and a private writable tmpfs |
| Sibling intel-feed | **60 top-level race tests (84 with subtests), no failures/skips**, including all **9 PostgreSQL integration tests**; formatting, vet, build and synthetic evaluation pass; disposable database helper also passes |

The container gate packages this host's compiled test/Zoli, Node/npm and required runtime libraries into a temporary scratch image, then removes the image. It tests isolated runtime behavior, not portable release packaging or macOS. An initial harness omitted the distribution-specific Node interpreter path; the corrected harness includes it. No guard failure was relaxed to make the gate pass.

Supported installation is explicit `zoli wrap npm -- ci` with npm 10 and supported v2/v3 locks. Only approved quarantine bytes enter an invocation-private offline cache. Publication metadata supplies both exact-version age and a strong archive digest; the archive must match it and the lockfile. Final release reloads verified feed state and checks unchanged project/config inputs before audit and npm execution. Project files are preserved. Unsupported commands/options/sources and incomplete evidence refuse installation.

The local project and approved scripts execute with normal user permissions after approval; runtime networking, nested installers and hostile local writes are outside this initial-install guarantee. Workspaces/bundled-age support, ad-hoc installs/npx, other managers, shims and doctor remain open Phase 2 work. Healthy live ingestion, broad deployed Rust/Go/hosted agreement, observed hosted CI and representative package coverage also remain gates. Static fixture success is not malware-detection accuracy evidence.

Working logs: `/tmp/zoli-foundations-20261030/zoli-final-ci.log`, `npm-guard-3.log`, `guard-container.log`, `go-final.json`, `feed-final-quality.log`, and `ephemeral-db.log`. This section and the [acceptance matrix](foundations.md) are the durable summary; temporary logs are not required to reproduce the gates. CI now provisions Node 22/npm 10.9.8 and runs the Linux container gate; no hosted run was triggered or observed.

## Live tunnel connection — 29 October 2026

The user supplied a replacement public HTTPS tunnel and authorized connecting the local client. The manifest authenticated with the already pinned Ed25519 key. Updated only the feed URL in the existing client configuration, retaining the key, independent rollback state and cache; saved the previous configuration beside it. No server changes were performed: the user requested manual homelab instructions.

- Normal Rust `zoli --json update` succeeded through the public HTTPS transport: **publication 347, 17,459 records**, manifest generated at `2026-10-29T17:58:22.286561153Z`. The first update replayed several hundred deltas from local sequence 2.
- The Go `examples/client-check` used the same pinned URL/key and queried `npm/left-pad@1.3.0`. It independently downloaded and verified publication 347, matched the hosted lookup, and authenticated its saved/reloaded cache.
- Complete parsed Go and Rust cache JSON objects were equal, including all records and the signed envelope.
- Rust's local check returned the same degraded/insufficient-information verdict and correctly blocked with exit 10. The signed source state reported GitHub HTTP 403 and an OSV failure on `MAL-2022-2.json`; neither source had successful freshness evidence. npm coverage was `reports_only`.
- Installed the supplied user service/timer for five-minute verified updates, using the existing client home. Exposed that home through `~/.zoli` and the current development binary through `~/.local/bin/zoli`.

This establishes real HTTPS transport, authenticated cache agreement and one live lookup comparison. It does **not** establish healthy ingestion, complete backfill, selective analysis readiness, a broad live query matrix, installation enforcement or production readiness. The original deferred live gate is now partially exercised; healthy-source acceptance remains open. Quick Tunnel hostnames are temporary and must be updated if the server's tunnel address changes.

## Dense local revalidation — 29 October 2026

Tested the existing uncommitted Phase 1 working tree on Linux GNU, with Rust/Cargo 1.98.0, Python 3.14.8 and Go `go1.26.10-X:nodwarf5 linux/amd64`. Builds used `CARGO_BUILD_JOBS=2`; Go oracle runs used `GOMAXPROCS=2` to limit pressure on the laptop. No changes were committed or pushed.

### Failures found and repaired

- The initial `make ci` passed formatting, fixture integrity and Clippy, then failed dependency policy on [RUSTSEC-2026-0382](https://rustsec.org/advisories/RUSTSEC-2026-0382) and [RUSTSEC-2026-0381](https://rustsec.org/advisories/RUSTSEC-2026-0381). Updated only `rustls-webpki` 0.103.15 → 0.103.16 and `webpki-roots` 1.0.9 → 1.0.10 in the pre-existing lockfile. No advisory suppression or policy relaxation was added.
- The first `make cache-conformance` authenticated all 16 Rust caches and reproduced every fixture, but rejected stale `PROVENANCE.json`: the reference source and Go version had changed since 18 October. Regenerated through `tools/generate-conformance.py`, then reproduced successfully with `--check`. All six fixture-family hashes remain unchanged; only provenance changed.

Final `Cargo.lock` SHA-256: `32bff2a9f41cae2f4b6b0d09293e72a8ff1097638af788f75bf0c518f4b4613a`. Reference source inventory SHA-256: `1074e0c9d1cf8c8c7371d124afaf378ede45ee3753d12545073579c33286eefd`. The intel-feed source still has no Git metadata; no remote commit equivalence is inferred.

### Results

| Check | Command / procedure | Result |
| --- | --- | --- |
| Original behavior baseline | `cargo test --workspace --locked` before dependency changes | 54 passed, 0 failed, 1 timing test ignored |
| Final required gates | `CARGO_BUILD_JOBS=2 make ci` | Passed: formatting, provenance, Clippy with warnings denied, dependency policy, build, tests |
| Expanded workspace suite | Test stage of final `make ci` | **61 passed, 0 failed, 1 intentionally ignored timing test**, run separately below |
| Dependency policy | `cargo deny --locked check` within `make ci` | `advisories ok, bans ok, licenses ok, sources ok`; existing permitted duplicate-version warnings remain |
| Go compatibility | `CARGO_BUILD_JOBS=2 GOMAXPROCS=2 make cache-conformance INTEL_FEED=../intel-feed` after regeneration | All fixture/provenance bytes reproduce; Go authenticates **16 Rust-written caches** |
| Concurrency stress | 20 runs each of `concurrent_updates_and_readers_agree_on_one_verified_cache` and `concurrent_processes_append_complete_audit_records`, selected with `--exact` | **40 successful test executions**: 480 concurrent cache update/read pairs and 160 audited child-process reports; no failures |
| Timing test | `cargo test -p zoli-cli --locked --offline --test baseline -- --ignored --nocapture` | 1 passed; all six four-package assessments complete; 24 artifact requests |

Seven new test functions exercise additional boundaries:

- Every strict byte prefix of a valid gzip package is rejected as incomplete, as is corruption of each of the eight footer bytes.
- A concatenated gzip member cannot hide a second package root.
- Duplicate manifest identity fields and non-UTF-8 JavaScript refuse completion.
- Exact compressed/expanded/source-byte and entry-count limits pass; lowering each by one refuses completion.
- Stale or failed source intelligence blocks a full scan **before any request reaches the controlled registry**.
- Fifteen invalid configuration variants produce error reports, including unsupported versions, invalid public keys, disallowed URL forms, unsupported policy values and zero budgets.
- Seven `CI` environment values verify interactive versus CI behavior; an explicit `--suspicious=warn` never weakens CI blocking.

The saved [timing measurement](../testdata/benchmarks/2026-10-29-linux-debug.json) records 260 ms for the first assessment and 262, 267, 266, 267, 267 ms for repeated assessments. First-run stages: feed verification 17 ms, inventory 1 ms, acquisition 25 ms, inspection 204 ms, query/policy 2 ms, reported total 255 ms. These are synthetic debug-profile loopback measurements with OS caches intact, not a production latency or detection-quality result.

To reproduce the extra timing measurement from the repository root, use an absolute output path (Cargo runs this integration test from its crate directory):

```sh
CARGO_BUILD_JOBS=2 make ci
CARGO_BUILD_JOBS=2 GOMAXPROCS=2 make cache-conformance INTEL_FEED=../intel-feed
ZOLI_BASELINE_OUT="$PWD/testdata/benchmarks/local-linux-debug.json" \
  cargo test -p zoli-cli --locked --offline --test baseline -- --ignored --nocapture
```

The additional concurrency stress can be repeated in Bash:

```sh
set -e
for ((round=1; round<=20; round++)); do
  cargo test -p zoli-intel --locked --offline --test storage \
    concurrent_updates_and_readers_agree_on_one_verified_cache -- --exact
  cargo test -p zoli-cli --locked --offline --test assessment \
    concurrent_processes_append_complete_audit_records -- --exact
done
```

This is repeated behavioral stress, not a race-detector or exhaustive interleaving proof.

### Limits

This does not validate a deployed homelab feed, live Rust/Go agreement, production registry behavior, macOS, release/static builds, installation interception, exhaustive fuzzing or malware detection accuracy. No untrusted package code ran. The separate Intel Feed homelab runbook's Compose files were validated with placeholder credentials; its PostgreSQL acceptance and live ingestion still need to run on the server.

## Phase 0 — 16 October 2026

### Environment

| Item | Value |
| --- | --- |
| OS | Fedora 44, Linux 7.2.7-200.fc44.x86_64 |
| Rust | rustc 1.98.0 (88d9e12ae 2026-08-18), cargo 1.98.0 (797e8a9bc 2026-08-05), selected through `rust-toolchain.toml` |
| rustup | 1.29.1 |
| cargo-deny | 0.20.2, installed with `cargo install --locked cargo-deny@0.20.2` |
| `Cargo.lock` | SHA-256 `cc77f412858ba10e89c87f552f9acd519b74885c50ae04fb4de192b194faaa8e` |
| Git | Local runs used the uncommitted tree that was later committed as `3bbfe88` and pushed to `vyusec/zoli` |

### Results

| Check | Command | Result |
| --- | --- | --- |
| Full local CI from a clean target directory | `cargo clean && make ci` | Passed (exit 0) |
| Formatting | `cargo fmt --all --check` | Passed |
| Lints | `cargo clippy --workspace --all-targets --locked -- -D warnings` | Passed, no warnings |
| Supply chain | `cargo deny --locked check` | `advisories ok, bans ok, licenses ok, sources ok` |
| License policy is enforced | Allowlist narrowed to `Apache-2.0` only, then restored | Failed as expected (`error[rejected]: failed to satisfy license requirements`); passed again after restore |
| Build | `cargo build --workspace --locked` | Passed |
| Tests | `cargo test --workspace --locked` | 11 passed, 0 failed, 0 ignored: 5 CLI integration, 3 `zoli-intel`, 3 `zoli-pms` |
| Fail-closed stubs | `zoli check --eco npm --name left-pad --ver 1.3.0`, `zoli serve` | Exit 3, nothing on stdout, explanatory stderr |
| Wrap never runs the package manager | Integration test with a fake `npm` first on `PATH` | The marker file was never created |
| Documentation links | Relative links and anchors in every Markdown file | All resolve (checked with a local script) |

### What this does not show

- **Hosted CI.** Not shown by these local runs. It is recorded separately [below](#hosted-ci--16-october-2026).
- **Release builds.** Release, musl static and macOS builds were not attempted; they belong to Phase 4.
- **Go-side claims.** Statements in ADR-004 and in the roadmap's plan corrections about Go behaviour come from reading the intel-feed source at the 16 October baseline. For the files cited, that source is blob-identical to `vyusec/intel-feed@7919b85`. No Go code was executed in this pass. The Phase 1 fixtures turn those readings into evidence.
- **Behaviour.** No feed, proxy, shim or policy behaviour exists yet, so none was validated.

### Reproduce

```sh
rustup toolchain install          # reads rust-toolchain.toml
cargo install --locked cargo-deny@0.20.2
cargo clean
make ci
```

## Hosted CI — 16 October 2026

GitHub Actions run [38869463032](https://github.com/vyusec/zoli/actions/runs/38869463032), triggered by the push of commit `3bbfe88` to `vyusec/zoli` `main`. Conclusion: **success**.

| Job | Runner image | Result | Evidence from the log |
| --- | --- | --- | --- |
| rustfmt + clippy | ubuntu-24.04 (20261012.334.1) | Success | Toolchain `1.98.0-x86_64-unknown-linux-gnu` installed from `rust-toolchain.toml`; `make fmt-check clippy` passed |
| cargo-deny | ubuntu-24.04 (20261012.334.1) | Success | `cargo-deny@0.20.2` built with `--locked`; `advisories ok, bans ok, licenses ok, sources ok` |
| test (ubuntu-latest) | ubuntu-24.04 (20261012.334.1) | Success | 11 passed, 0 failed |
| test (macos-latest) | macos-26-arm64 (20261012.601) | Success | Toolchain `1.98.0-aarch64-apple-darwin`; 11 passed, 0 failed, including the Unix-only fake-`npm` test |

### What this does not show

- **x86_64 macOS.** Not covered; it joins the Phase 4 matrix.
- **Runner drift.** GitHub warned that `ubuntu-latest` moves to Ubuntu 26 from 19 October 2026, so later runs may use a different image than this evidence.
- **Release and static builds.** Not attempted (Phase 4).

## Phase 0 revalidation — 17 October 2026

On the clean working tree at `7d3b37e20b73b8551b17afb0276af78e94251e80`, before Phase 1 changes, `make ci` passed: formatting, Clippy with `-D warnings`, cargo-deny, build and all 11 tests. No remaining Phase 0 gate was found. The hosted evidence above remains the 16 October run; no new hosted run was requested or observed.

The local environment is Linux `7.2.11-200.fc44.x86_64`, Rust/Cargo `1.98.0`, and cargo-deny `0.20.2`. The baseline `Cargo.lock` SHA-256 remains `cc77f412858ba10e89c87f552f9acd519b74885c50ae04fb4de192b194faaa8e`. Cargo required advisory-database cache access outside the workspace for its lock file.

## Phase 1 kickoff — 17 October 2026

These results cover the Phase 1 working tree based on `7d3b37e`, including the new generator, committed fixtures and Rust string writer. They are local results; the changes have not been pushed and have no new hosted CI evidence.

### Environment and reference source

- Rust/Cargo `1.98.0`; cargo-deny `0.20.2`; Python `3.14.8`.
- Go `go1.26.9-X:nodwarf5 linux/amd64`, used only for reference fixture generation.
- Source: the local `/home/vegeta/Documents/intel-feed` module. It has no `.git` metadata, so the fixture provenance records a null commit. The [provenance inventory](../testdata/conformance/PROVENANCE.json) hashes the generator, wrapper, copied build inputs and all output files. No equality with a specific GitHub commit is asserted for these fixtures.
- Generation copies the build inputs to a temporary module, overlays `cmd/conformance-gen` there, and does not edit the original source. Go module downloads are disabled; the existing module cache was used. The compiler required access to its ccache outside the workspace.

### Results

| Check | Command or procedure | Result |
| --- | --- | --- |
| Generate reference fixtures | `python3 tools/generate-conformance.py --intel-feed /home/vegeta/Documents/intel-feed` | Passed: 43 string cases, 5 validated/normalized record encodings, 12 normalization cases, 27 query cases |
| Reproduce the reference corpus | Same command with `--check` | Passed: every fixture and provenance file reproduced exactly, holding only the generation timestamp fixed |
| CI fixture integrity | `make conformance-check` (also part of `make ci`) | Passed: fixture, generator/wrapper and inventoried tree hashes consistent; requires neither Go nor upstream source |
| Negative integrity check | Copied the corpus to a temporary directory, appended one byte to `queries.json`, invoked the verifier | Rejected the changed fixture as expected; original files were untouched |
| Full workspace quality gates | `make ci` | Passed: formatting, fixture checks, Clippy `-D warnings`, cargo-deny, build and tests |
| Tests | `cargo test --workspace --locked`, as part of `make ci` | 13 passed, 0 failed: original 11 plus 2 new string-writer integration tests |
| Go string conformance | `strings_match_go_in_both_modes` | All 43 strings matched Go bytes in both hash-row and marshal modes (86 comparisons) |
| Writer composition | `string_writer_appends_without_adding_row_delimiters` | Passed: the primitive appends to existing JSON without adding a row newline |
| Operational refusal | Existing CLI integration tests in the workspace run | Passed: no operational command checks/allows/runs an install; fake `npm` is never executed |
| Tooling and documentation | Python AST parse, relative documentation path checks, `git diff --check` | Passed |

The string corpus demonstrates that marshal mode escapes `<`, `>` and `&`, while hash mode preserves them. ADR-004's incomplete HTML table entry was corrected accordingly.

### What this does not show

- **Full Go parity.** Rust has no complete record/time serializer, normalization, version matching, envelope verification, artifact/delta processing or cache implementation yet. The record, identity and query corpora were generated from Go, but are not yet compared with Rust implementations.
- **Complete fixture coverage.** Envelope, artifact, delta, cache and live-delivery families are pending, along with a larger query/selector matrix. Future-dated query inputs avoid the moving one-hour freshness boundary and do not prove exact boundary behavior.
- **Package inspection or enforcement.** No dependency inventory, local scanner, aggregate policy, proxy or shim behavior is implemented. `scan` and `inspect` are planned command names, not working commands.
- **Live feed delivery and hosted CI.** Neither was run in this pass. A public HTTPS staging feed and trusted public key remain prerequisites for the live acceptance gate.
- **Detection quality or performance.** Synthetic reference cases are not malware-detection accuracy evidence. The local scanner and its cold/repeated timing baseline have not been built.

## Phase 1 implementation — 18 October 2026

This entry supersedes the implementation limits in the historical kickoff above. It covers the uncommitted Phase 1 implementation on the existing workspace. The user explicitly deferred the live feed comparison; it was not attempted and no transport restriction was weakened. No changes were pushed and no new hosted run is claimed.

### Environment and provenance

- Linux `7.2.11-200.fc44.x86_64`; Rust `1.98.0 (88d9e12ae 2026-08-18)`; Cargo `1.98.0 (797e8a9bc 2026-08-05)`; cargo-deny `0.20.2`; Python `3.14.8`.
- Go `go1.26.9-X:nodwarf5 linux/amd64`, development-only oracle.
- `Cargo.lock` SHA-256: `013e45f3b02dad8ff86ed70c7f3cbefe6fb19c688cf818a649ff785955edc60e`.
- Executed local intel-feed build-input inventory SHA-256: `0024352b0d32064c3d13de946464e497a968f72f062507447a29909fb6906926`. The handoff has no Git metadata; [PROVENANCE.json](../testdata/conformance/PROVENANCE.json) records its commit as null. Generation disables Go module downloads and edits only the temporary copy.
- Ring/Go compiler caches and cargo-deny's advisory database required approved access outside the workspace. Controlled registry tests used only loopback HTTPS with explicit private-network and CA configuration.

### Executed results

| Check | Command or evidence | Result |
| --- | --- | --- |
| All required local gates | `make ci` | Exit 0: rustfmt, fixture provenance, Clippy `-D warnings`, cargo-deny, build and tests |
| Test suite | `cargo test --workspace --locked` inside `make ci` | **54 passed, 0 failed, 1 intentionally ignored timing test**; the timing test was run separately |
| Dependency policy | `cargo deny --locked check` | `advisories ok, bans ok, licenses ok, sources ok`; duplicate-version warnings remain allowed by existing policy |
| Licenses | `deny.toml` and `NOTICE` | Explicit Phase 1 allowances: BSD-3-Clause for dalek/subtle, BSL-1.0 for dragonbox, ISC for TLS dependencies, CDLA-Permissive-2.0 for root data; no advisory ignore added |
| Oracle generation | `python3 tools/generate-conformance.py --intel-feed ../intel-feed` | Six families: 43 strings, 5 records, 15 identities, 27 queries, 42 feed/update cases, 2,072 npm constraint checks and 1,369 comparisons |
| Reproduction and reverse cache loading | `make cache-conformance INTEL_FEED=../intel-feed` | All fixtures/provenance reproduced exactly; **Go `client.Load` authenticated 16 Rust-written caches** |
| Forward cache loading and byte parity | `zoli-intel/tests/conformance.rs` | Go positive caches verify in Rust; exact encoding/hash/query/cache bytes agree. Shared negatives reject; same-sequence equivocation is an intentional stricter Rust rejection |
| Trust/recovery | `zoli-intel/tests/storage.rs` | Failed updates preserve state/cache; missing/corrupt/interrupted cache refuses load and recovers through verified update; corrupt/lost state never resets automatically; concurrent readers/writers agree |
| Resource/destination limits | `zoli-intel/tests/limits.rs`, inspector/CLI suites | Oversize rows/descriptors, broken gzip, disallowed IPs, unsafe/duplicate/link/special paths, invalid source/identity, unsupported executables/opaque formats and worker RSS failure refuse success |
| npm graph | `zoli-pms/tests/inventory.rs` | v2/v3, shrinkwrap precedence, nested versions, aliases/scopes/private identities, dev/optional/peer flags, bundled metadata, stale roots and unsupported/missing sources |
| Static rules and benign controls | `zoli-inspect/tests/inspection.rs` | All three flow rules have original file/line evidence; TSX/inline hooks, exports, environment collections, benign networking/comments/shadowing and informational eval tested |
| HTTPS/authentication | `zoli-cli/tests/registry.rs` | Real controlled TLS, CA rejection, private opt-in, same/cross-origin redirects, scoped authorization, no token forwarding, unapproved/HTTP redirect and loop rejection |
| Aggregate CLI and audit | `zoli-cli/tests/assessment.rs` | Feed/local/aggregate scopes, malicious/suspicious interactive/CI exits, source freshness failures, strong SRI failures, no hook execution, bundled uncertainty/coverage, redaction, audit failure and eight concurrent process appends |
| Future install commands | Existing CLI contract tests | `wrap/serve/shims/doctor` refuse; fake npm never executes |
| Working-tree/documentation hygiene | `git diff --check`, relative Markdown path/anchor checks | Passed |

Interrupted-cache tests model durable state newer than cache and verify restart behavior. They do not simulate a physical power cut or exhaust every filesystem failure. Resource tests are bounded synthetic inputs, not exhaustive fuzzing.

### First and repeated timing baseline

Executed `cargo test -p zoli-cli --locked --offline --test baseline -- --ignored --nocapture` against the final implementation. The saved [measurement](../testdata/benchmarks/phase1-linux-debug.json) contains all stage timings and conditions.

| Condition | Wall time |
| --- | --- |
| First assessment after fresh Zoli state | 266 ms |
| Five repeated assessments | 267, 265, 266, 266, 284 ms |
| First run stage times | Feed verification 17 ms; inventory 2 ms; acquisition 28 ms; local inspection 205 ms; query/policy 3 ms; reported total 260 ms |

Four packages include nested versions, a scoped development dependency and approximately 44 KiB of benign source each. All six assessments completed with no actionable findings; 24 artifact requests prove reacquisition on every run. There is no analysis-result cache. Times use the debug profile and controlled loopback HTTPS; OS caches were not flushed. They are neither a production latency estimate nor a speed target.

### Remaining evidence

- **Live feed agreement:** ADR-004 gate 4 is deferred at the user's explicit request. Synthetic signed publications and local HTTPS registry tests are not deployed-feed evidence.
- **Platform/release builds:** the implementation was tested locally on Linux GNU. New hosted Linux/macOS tests, musl/static releases and macOS release builds were not run or inferred from the historical Phase 0 workflow.
- **Install enforcement:** no proxy, shims, quarantine-release enforcement, real npm install or warm-cache bypass gate has run; these remain Phase 2.
- **Detection quality:** finite synthetic tests establish behavior for the declared rules. They do not establish recall/precision, arbitrary callback/helper/cross-file data flow, whole-program reachability or absence of hidden malware. The worker has monitored resources and cleared environment, not an OS sandbox.
