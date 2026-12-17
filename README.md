# Zoli

An install-time package firewall. Zoli is being built to wrap `npm` and related package managers, check resolved package versions against the signed [Zoli intel feed](https://github.com/vyusec/intel-feed), inspect package contents locally, and block disallowed artifacts before they reach the package manager or their install scripts run.

- **One Rust binary.** No Node.js, Python or Go runtime, and no intelligence-service account. Releases are static Linux musl (x86_64) and macOS (x86_64/arm64) archives, checksum-pinned per release.
- **Local verdicts.** Lookups use a verified local copy of the feed, so installs never reveal your dependencies to a service.
- **Fails closed.** No error path, stale state or unimplemented command ever allows an install silently.

## Status

**Phase 0 complete. Phase 1 implemented and validated locally. Phase 2 (npm guard) implemented and validated locally and on hosted Linux/macOS CI on 20 November 2026.** Working commands verify and cache the signed feed, check exact npm identities, inspect local archives, assess npm lockfile dependencies, and guard locked and ad-hoc npm installation plus `npx`. Live HTTPS delivery, Rust/Go cache agreement and one hosted lookup were verified against a degraded feed; healthy-source acceptance remains pending, and hosted CI is green ([run](https://github.com/vyusec/zoli/actions/runs/44621477457)). Phase 2 now implements guarded `npm ci`, `npm install`, `npx`, interactive/CI shims and `doctor`. `serve` and unsupported managers still refuse operation. Phase 3 is complete locally, including guarded pip, uv, Poetry and pipx installation, and Phase 4 (checksum-pinned installer, release matrix, CI recipe, uninstall) is implemented and locally validated for the static Linux musl target; the hosted release workflow and macOS release builds remain unexecuted until a tag is pushed. See [progress](docs/progress.md) and [validation](docs/validation.md#phase-2-completion--20-november-2026).

## Install

Releases publish one archive per target plus `install.sh` and `SHA256SUMS` at immutable versioned URLs. The installer requires an exact version (never `latest`), verifies the archive SHA-256 before extracting, and refuses unsupported platforms, checksum mismatches and foreign binaries. It writes a feed config only from explicit `--feed-url`/`--feed-key` values and never overwrites an existing config silently.

```sh
VERSION=0.1.0
curl -fsSLO "https://github.com/vyusec/zoli/releases/download/v$VERSION/install.sh"
curl -fsSLO "https://github.com/vyusec/zoli/releases/download/v$VERSION/SHA256SUMS"
grep ' install.sh$' SHA256SUMS | sha256sum --check -
sh install.sh --version "$VERSION" \
  --feed-url https://feed.example.org/feed \
  --feed-key '<base64 Ed25519 public key>'
zoli shims install --shell bash
zoli update && zoli doctor
```

See [install, CI recipe and uninstall](docs/install.md) for the GitHub Actions recipe, checksum pinning in automation, and `install.sh --uninstall [--purge]`.

## Assess packages

Configure a pinned public HTTPS feed URL and Ed25519 key in `$ZOLI_HOME/config.json` (default `~/.zoli`). See [configuration](docs/configuration.md) for the exact schema and private registry permissions.

```sh
zoli update
zoli status
zoli check --eco npm --name left-pad --ver 1.3.0
zoli check --eco PyPI --name example-package --ver 1.0.0
zoli inspect ./package.tgz --eco npm --name example --ver 1.0.0
zoli inspect ./example-1.0-py3-none-any.whl --eco PyPI --name example --ver 1.0 --sha256 <hex>
zoli scan --lockfile ./package-lock.json --json --ci
```

`check` uses only the feed for npm or PyPI, with optional `--sha256` artifact selection. PyPI supports exact versions, OSV event ranges and Go-compatible constraint strings. Oversized matching work refuses the query; malformed constraints preserve the feed’s uncertain-match result. Guarded pip, uv, Poetry and pipx installation is described below.

`check` uses only the feed; `inspect` uses only the local artifact. `scan` combines verified intelligence, the exact dependency graph, integrity-checked registry downloads, and isolated static inspection. npm lockfiles v2/v3 and explicitly approved private HTTPS registries are supported. No package code or lifecycle hook executes during assessment.

Malicious feed matches block, including uncertain matches. Suspicious feed or local findings warn interactively and block in CI. Intelligence older than one hour, degraded sources, or missing freshness evidence block. Unsupported content and missing dependency coverage produce a nonzero incomplete result. Every released report is audited first.

Exit codes are deterministic: `0` allow (or interactive warn), `1` runtime/config/audit error, `2` usage error, `3` unimplemented command or manager, `10` policy block (including `doctor` blockers), `12` incomplete assessment. Guarded installs preserve the package manager's own exit status once it runs.

Static checks cover credential data flowing to requests, downloaded data flowing to execution, and decoded constants flowing to dynamic execution. Findings carry artifact identity, file/line evidence, rule versions, and limitations. A completed scan without findings does not prove safety. There is no speed target or analysis-result cache yet.

The [foundation acceptance matrix](docs/foundations.md) records remaining acceptance gates. [Phase 3](docs/phase3-python.md) is complete locally.

```sh
zoli select --python-full-version 3.12.4 --sys-platform linux \
  --platform-machine x86_64 --platform-tag manylinux_2_17_x86_64 \
  --root 'app[test]' --requirements requirements.txt app-*.whl lib-*.whl
```

`select` proves a pinned wheel set is a complete dependency selection for the explicit target — dependencies, extras, markers, wheel tags and `Requires-Python` — with local inspection, policy and audit. It performs no feed check, download or installation.

## Guarded pip installation (Phase 3)

```sh
zoli wrap pip -- install -r requirements.txt
zoli wrap pip -- install -r requirements.txt --target vendor
```

The requirements file must be the complete hash-pinned set (`name==version --hash=sha256:…` for every distribution, including transitive dependencies). Zoli acquires each exact wheel from the approved index (public PyPI by default), verifies its pinned digest, inspects it, checks the signed feed and the 24-hour publish-age floor (PEP 691 `upload-time`; indexes without that evidence block), and proves the set is a complete selection for pip's own interpreter. Only then does real pip run, offline against a private approved wheelhouse with a sanitised environment and empty pip config, after a final input/feed/index/wheelhouse recheck. pip output and exit status are preserved. Sdists, unpinned or URL/editable requirements, unapproved index overrides and platform/python/build overrides refuse before pip starts. See [Phase 3](docs/phase3-python.md#guarded-pip-installation-milestone-4) for the exact surface and limits.

## Guarded uv, Poetry and pipx installation (Phase 3)

```sh
zoli wrap uv -- pip install -r requirements.txt --target vendor
zoli wrap poetry -- install --no-root --venv .venv
zoli wrap pipx -- install fixture==1.0 -r requirements.txt
```

The same complete hash-pinned assessment as guarded pip applies. uv runs offline against the private approved wheelhouse with its config/cache/environment sanitised (`uv sync`/`add`/`tool` refuse). Poetry installs the locked groups/extras into an existing venv from a private staging copy whose only source is a loopback index serving the approved bytes; root-package builds and non-index sources refuse. pipx installs one pinned application through its uv backend only, confined to the wheelhouse; unpinned/URL/editable specs and `--pip-args` refuse. See [Phase 3](docs/phase3-python.md#uv-poetry-and-pipx-adapters-milestone-5) for the exact surfaces and limits.

## Guarded npm installation (Phase 2)

```sh
zoli wrap npm -- ci
zoli wrap npm -- ci --foreground-scripts
zoli wrap npm -- install
zoli wrap npm -- install left-pad@1.3.0
zoli wrap npx -- cowsay@1.6.0 hello
```

`ci` requires npm 10, a supported v2/v3 lockfile and a fresh verified feed. `install` resolves the requested or existing dependency set with npm metadata only in a temporary directory, assesses the exact resolved tree, writes the approved lockfile, and only then lets npm install offline from Zoli's approved cache. `npx` follows the same resolve/assess/install path and runs only the selected package's declared executable from a temporary approved installation. Ad-hoc installs do not edit `npm-shrinkwrap.json`; use `ci` for those projects.

Every path checks every recorded dependency, obtains full registry publication metadata, requires at least **24 hours** of publish age, verifies lockfile and registry integrity, and statically inspects quarantined artifacts. Only complete approval populates an invocation-private cache. Zoli rechecks project inputs and the current feed before running npm. Bundled dependencies inherit the containing archive's publication age and integrity; they are never fetched separately.

npm output and exit status are preserved; Zoli diagnostics go to stderr and structured reports to the audit log. `--ignore-scripts` and `--foreground-scripts` control script execution; `install` also accepts `--save-dev` and `--save-exact`. See [configuration](docs/configuration.md#guarded-npm-installation) for supported routing and explicit refusals. The project and approved lifecycle scripts remain trusted execution; this is not a runtime sandbox.

```sh
zoli shims install --shell bash        # bash, zsh or fish
zoli shims install --ci                # PATH directory; prints/appends $GITHUB_PATH
zoli doctor                            # local prerequisites, feed, npm, shims and project
zoli shims uninstall --shell bash
zoli shims uninstall --ci
```

Interactive shims call `zoli wrap`, so supported npm, npx, pip, uv, Poetry and pipx entry points are guarded without changing normal command syntax. PATH shims cover scripts and CI. `doctor` exits 10 for blockers such as a missing config, a stale feed, missing npm 10 or supported pip, unsafe permissions or an incomplete project inventory, and reports every blocker with its next step in one run.

Not yet supported: `serve` proxy interception, pnpm/yarn/bun adapters, workspaces, ad-hoc `npm-shrinkwrap.json` edits, and source-distribution execution. Their gates remain open in [foundations](docs/foundations.md).

Verdicts come from a feed client that reproduces the Go reference client exactly. That requirement is the project's main technical risk, described in [ADR-004](docs/decisions/ADR-004-feed-client-faithfulness.md).

## Build

Requires rustup. The toolchain is pinned in `rust-toolchain.toml`. `make ci` also uses Python 3 for fixture provenance checks and Node 22/npm 10.9.8 for real install tests. Go is needed only to regenerate the development fixtures, not to build or run Zoli.

```sh
make build        # cargo build --workspace --locked
make test
make ci           # fmt-check, fixture provenance, clippy -D warnings, cargo-deny, build, test
make npm-guard-container # Linux Docker gate; no external network or host mounts
make package VERSION=0.1.0 TARGET=x86_64-unknown-linux-musl # release archive + SHA256SUMS in dist/
make installer-test      # offline installer gate (fixture archives)
make ci-recipe-test      # local simulation of the GitHub Actions recipe
```

`make deny` needs `cargo install --locked cargo-deny@0.20.2`.

## Layout

```text
crates/
  zoli-cli     the zoli binary
  zoli-intel   verified feed client and verdicts (Go-faithful)
  zoli-inspect bounded archive and JavaScript/TypeScript inspection
  zoli-policy  allow / warn / block decisions, audit
  zoli-proxy   approved registry acquisition; no interception listener
  zoli-pms     package-manager adapters
  zoli-shell   bash/zsh/fish and CI PATH shims
docs/          architecture, roadmap, progress, validation, threat model,
               configuration, shell integration, decisions/ (ADRs)
testdata/      conformance/ (Go-generated), mock-registry/, fixtures/
```

## Documentation

- [Architecture](docs/architecture.md)
- [Install, CI recipe and uninstall](docs/install.md)
- [Roadmap](docs/roadmap.md), [progress](docs/progress.md), [validation](docs/validation.md)
- [Threat model](docs/threat-model.md)
- [Configuration](docs/configuration.md), [shell integration](docs/shell-integration.md)
- Decisions: [ADR-001](docs/decisions/ADR-001-rust.md) · [ADR-002](docs/decisions/ADR-002-interception.md) · [ADR-003](docs/decisions/ADR-003-intel-sources.md) · [ADR-004](docs/decisions/ADR-004-feed-client-faithfulness.md) · [ADR-005](docs/decisions/ADR-005-trust-bootstrap.md)
- [Local package analysis and performance priorities (ADR-006)](docs/decisions/ADR-006-local-package-analysis.md)

## License

[Apache 2.0](LICENSE).
