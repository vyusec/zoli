.PHONY: build test fmt fmt-check conformance-check cache-conformance clippy deny ci
INTEL_FEED ?= ../intel-feed

build:
	cargo build --workspace --locked

test:
	cargo test --workspace --locked

fmt:
	cargo fmt --all

fmt-check:
	cargo fmt --all --check

conformance-check:
	python3 tools/generate-conformance.py --verify

# Development gate requiring the pinned Go source and already cached modules.
cache-conformance:
	ZOLI_CONFORMANCE_CACHE_OUT="$(CURDIR)/target/rust-caches" cargo test -p zoli-intel --locked --test conformance signed_snapshots_and_deltas_match_go
	python3 tools/generate-conformance.py --intel-feed "$(INTEL_FEED)" --check --rust-caches target/rust-caches

clippy:
	cargo clippy --workspace --all-targets --locked -- -D warnings

deny:
	cargo deny --locked check

# Core host gates. Linux CI also runs npm-guard-container.
ci: fmt-check conformance-check clippy deny build test

# Negative control: proves why Phase 2 must control the npm cache before execution.
.PHONY: npm-cache-probe
npm-cache-probe:
	python3 tools/probe-npm-cache.py

# Linux development runtime in Docker, no external network or host mounts.
.PHONY: npm-guard-container
npm-guard-container:
	python3 tools/test-npm-guard-container.py

# Phase 4 release packaging. VERSION and TARGET select one ADR-001
# release target; the version is embedded in the binary and verified
# again at packaging and install time.
.PHONY: release-build package installer-test ci-recipe-test
VERSION ?= 0.0.0-dev
TARGET ?= x86_64-unknown-linux-musl
SOURCE_DATE_EPOCH ?= $(shell git log -1 --format=%ct 2>/dev/null || echo 0)

release-build:
	ZOLI_RELEASE_VERSION="$(VERSION)" SOURCE_DATE_EPOCH="$(SOURCE_DATE_EPOCH)" \
		cargo build --locked --release -p zoli-cli --target "$(TARGET)"

package: release-build
	SOURCE_DATE_EPOCH="$(SOURCE_DATE_EPOCH)" python3 tools/package-release.py \
		--version "$(VERSION)" --target "$(TARGET)" \
		--binary "target/$(TARGET)/release/zoli" --out-dir dist

# Offline installer gate: fixture archives over file:// and a local HTTP
# server, checksum refusal, upgrade, config handling, uninstall/purge.
installer-test:
	sh tools/test-installer.sh

# CI recipe gate: temp HOME, installer, CI PATH shims first on PATH,
# guarded/unsupported entry points and doctor exit codes. Uses the
# debug binary unless ZOLI_BIN points at a release build.
ci-recipe-test:
	sh tools/test-ci-recipe.sh
