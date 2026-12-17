# Install, CI recipe and uninstall (Phase 4)

Phase 4 ships three release targets (ADR-001): static `x86_64-unknown-linux-musl`,
`x86_64-apple-darwin` and `aarch64-apple-darwin` (macOS binaries link only
system libraries). Linux arm64 is not a release target; the installer
refuses it rather than approximating. Each release publishes one
`zoli-<version>-<target>.tar.gz` per target (containing `zoli`, `LICENSE`
and `NOTICE`), the `install.sh` installer, and a `SHA256SUMS` file covering
all of them, at immutable versioned URLs.

No release signature is published yet. Checksum pinning is the Phase 4
gate: verify downloads against `SHA256SUMS`, and pin
`--expected-sha256` in automation so even a replaced `SHA256SUMS` cannot
substitute an archive. Signing remains future (Phase 5) work.

## Install

Download the installer from the exact release you want, check it against
that release's `SHA256SUMS`, then run it with an exact version. The
installer never resolves `latest`.

```sh
VERSION=0.1.0
curl -fsSLO "https://github.com/vyusec/zoli/releases/download/v$VERSION/install.sh"
curl -fsSLO "https://github.com/vyusec/zoli/releases/download/v$VERSION/SHA256SUMS"
grep ' install.sh$' SHA256SUMS | sha256sum --check -   # shasum -a 256 --check on macOS
sh install.sh --version "$VERSION"
```

What the installer does, in order:

1. Validates the version (exact `X.Y.Z`, optionally `-prerelease`), the
   platform (exactly the three release targets) and any feed/config
   options — before downloading anything.
2. Downloads `SHA256SUMS` and the versioned archive for your platform
   over HTTPS, and verifies the archive SHA-256 against the single
   matching `SHA256SUMS` entry, plus `--expected-sha256` when given.
   A mismatch, a missing/duplicate entry, or a partial download installs
   nothing.
3. Checks the archive contains exactly one regular-file `zoli`,
   `LICENSE` and `NOTICE` (duplicates, extras, traversal names and
   symlinked members refuse), extracts only the binary, and
   smoke-tests that it runs and reports `zoli <version>` — a
   wrong-version binary inside a correctly checksummed archive still
   refuses.
4. Writes config if asked (below), then atomically renames the binary
   into the bin directory (default `~/.local/bin`; `--bin-dir` or
   `--prefix` overrides) and records version, target and digests in
   `$ZOLI_HOME/install.json`.

An existing binary is replaced only when the install record proves this
installer put it there (recorded path and digest both match); a foreign,
modified, symlinked or relocated binary refuses without `--force`, before
anything is created or downloaded content is extracted. Reinstalling the same version is idempotent, and installing a
newer version is an upgrade through the same checks. `--dry-run` prints
the plan and changes nothing.

### Feed configuration

The repository carries no deployed feed endpoint or key, so the installer
never invents one. If `$ZOLI_HOME/config.json` (default `~/.zoli/config.json`)
already exists it is left untouched. To write a new one, pass the
operator-pinned values explicitly:

```sh
sh install.sh --version "$VERSION" \
  --feed-url https://feed.example.org/feed \
  --feed-key '<base64 Ed25519 public key>'
```

The URL must be HTTPS, end in `/feed`, use port 443 or none, and carry no
credentials/query/fragment; the key must be base64 for exactly 32 bytes.
The file is written mode 0600. `--force-config` replaces an existing
config and keeps `config.json.zoli-backup` beside it. With neither an
existing config nor feed options, the binary installs but feed commands
and `zoli doctor` refuse until a config exists — fail-closed, never a
silent placeholder. `--require-config` turns that case into an installer
failure, which is what CI should use.

After installing:

```sh
zoli shims install --shell bash   # or zsh/fish; --ci for PATH shims
zoli update                       # fetch and verify the signed feed
zoli doctor                       # exit 10 while any blocker remains
```

Make sure the bin directory is on `PATH` before the real package
managers; the installer warns when it is not.

### Test-fixture override

`--base-url` / `ZOLI_INSTALL_BASE_URL` changes the download base (the
versioned path layout is unchanged). Non-HTTPS bases are refused unless
`ZOLI_INSTALL_ALLOW_INSECURE_BASE=1` is set **and** the base is `file://`
or `http://` on localhost/127.0.0.1. That override exists for the offline
installer tests (`make installer-test`); checksum verification still
applies in full. Do not use it for real installs.

## GitHub Actions recipe

Pin the version and the archive checksum. The checksum differs per
platform, so pin the one for your runner (from the release `SHA256SUMS`).

```yaml
jobs:
  build:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    env:
      ZOLI_VERSION: 0.1.0
      # SHA-256 of zoli-0.1.0-x86_64-unknown-linux-musl.tar.gz
      ZOLI_ARCHIVE_SHA256: "<pin from the release SHA256SUMS>"
    steps:
      - uses: actions/checkout@<pinned-sha> # pin your checkout action
      - name: Install zoli (checksum-pinned)
        env:
          ZOLI_FEED_URL: ${{ vars.ZOLI_FEED_URL }}
          ZOLI_FEED_KEY: ${{ vars.ZOLI_FEED_KEY }}
        run: |
          set -euo pipefail
          base="https://github.com/vyusec/zoli/releases/download/v$ZOLI_VERSION"
          curl -fsSLO "$base/install.sh"
          curl -fsSLO "$base/SHA256SUMS"
          grep ' install.sh$' SHA256SUMS | sha256sum --check -
          sh install.sh --version "$ZOLI_VERSION" \
            --expected-sha256 "$ZOLI_ARCHIVE_SHA256" \
            --bin-dir "$HOME/.local/bin" \
            --feed-url "$ZOLI_FEED_URL" --feed-key "$ZOLI_FEED_KEY" \
            --require-config
          echo "$HOME/.local/bin" >> "$GITHUB_PATH"
      - name: Guard package managers in this job
        run: |
          set -euo pipefail
          zoli shims install --ci   # also appends the shim dir to $GITHUB_PATH
          zoli update               # fresh, verified feed or the job stops
          zoli doctor               # exit 10 on any blocker
      # Subsequent steps: npm/pip/uv/poetry/pipx resolve through the
      # shims. Unsupported managers (pnpm, yarn, bun) refuse explicitly.
      - run: npm ci
```

Caveats that are part of the contract, not recipe bugs:

- **Feed freshness is one hour.** `zoli update` must run in the job (or
  the cache must be younger than an hour); a restored cache older than
  that blocks installs. Do not cache `~/.zoli` across jobs expecting it
  to stay valid, and never weaken the bound to make CI pass.
- **Shims only guard PATH resolution.** A step that calls a package
  manager by absolute path, or a nested installer spawned by a lifecycle
  script, is outside the guard (see the threat model, T6).
- **Doctor is a gate, not a formality.** Exit 10 means a blocker (stale
  or degraded feed, missing config, wrong npm/pip major, unsafe
  permissions). Fix the blocker; do not `|| true` it.
- On macOS runners use the matching archive checksum
  (`aarch64-apple-darwin` for `macos-latest`, `x86_64-apple-darwin` for
  Intel runners) and `shasum -a 256 --check` instead of `sha256sum`.

`make ci-recipe-test` simulates this recipe locally: fixture install,
CI shims first on `PATH`, guarded and unsupported entry points refusing,
and doctor exit codes without a verified feed.

## Uninstall

```sh
sh install.sh --uninstall            # shims + binary; config/audit/cache kept
sh install.sh --uninstall --purge    # also delete the whole Zoli home
```

Uninstall runs `zoli shims uninstall` for bash, zsh, fish and CI PATH
shims first (rc-file backups are kept), then removes the binary only when
the install record matches its digest; a foreign or modified binary
refuses without `--force`, and a shim failure keeps the binary so you can
fix the problem and retry. Config, audit log, cache and rollback state
survive a plain uninstall — reinstalling later reuses them. `--purge`
deletes the Zoli home only when it looks like one (config/cache/log
present) and never targets `/`, `$HOME`, a top-level directory, a path
containing `$HOME`, or any path with `.`/`..` components — even with
`--force`. Use the same `--bin-dir` /
`--zoli-home` you installed with. `--dry-run` previews either form.

## Release process (maintainers)

Pushing a `vX.Y.Z` tag runs `.github/workflows/release.yaml`: the three
ADR-001 targets build with the pinned toolchain (`rust-toolchain.toml`),
`--locked`, the tag version embedded in the binary, and
`SOURCE_DATE_EPOCH` from the tagged commit. The Linux job verifies the
musl binary is statically linked; macOS jobs verify architecture and
system-only library linkage. Archives are packaged deterministically by
`tools/package-release.py` (fixed uid/gid/mode/mtime, closed member set,
binary `--version` checked where it can execute). The publish job merges
checksums, adds `install.sh`, verifies `SHA256SUMS`, and creates the
GitHub release. `workflow_dispatch` with a version input is a dry run:
same builds and packaging, nothing published.

Locally, `make package VERSION=X.Y.Z TARGET=<target>` builds and packages
one target into `dist/`; `make installer-test` and `make ci-recipe-test`
run the offline gates.
