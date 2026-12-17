#!/usr/bin/env python3
"""Package one zoli release archive deterministically and update SHA256SUMS.

Used by the release workflow (per target) and by `make package` locally.
The archive is a closed set — zoli, LICENSE, NOTICE under
zoli-<version>-<target>/ — with fixed uid/gid/mode/mtime so identical
inputs produce identical bytes on Linux and macOS runners. The binary's
`--version` must match the requested version; packaging a mismatched
binary refuses.
"""

import argparse
import gzip
import hashlib
import io
import os
import subprocess
import sys
import tarfile

TARGETS = (
    "x86_64-unknown-linux-musl",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def add_member(archive: tarfile.TarFile, name: str, data: bytes, mode: int, mtime: int) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = mode
    info.mtime = mtime
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.type = tarfile.REGTYPE
    archive.addfile(info, io.BytesIO(data))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True, help="release version, e.g. 0.1.0")
    parser.add_argument("--target", required=True, choices=TARGETS)
    parser.add_argument("--binary", required=True, help="path to the built zoli binary")
    parser.add_argument("--out-dir", default="dist", help="output directory (default: dist)")
    parser.add_argument(
        "--source-date-epoch",
        type=int,
        default=int(os.environ.get("SOURCE_DATE_EPOCH", "0")),
        help="mtime embedded in the archive (default: $SOURCE_DATE_EPOCH or 0)",
    )
    parser.add_argument(
        "--skip-version-check",
        action="store_true",
        help="do not run the binary (cross-packaging a foreign-arch binary)",
    )
    args = parser.parse_args()

    version = args.version.removeprefix("v")
    if not version or any(c not in "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz.+-" for c in version):
        print(f"package-release: invalid version: {args.version}", file=sys.stderr)
        return 1

    with open(args.binary, "rb") as handle:
        binary = handle.read()
    if not binary:
        print("package-release: binary is empty", file=sys.stderr)
        return 1

    if not args.skip_version_check:
        reported = subprocess.run(
            [args.binary, "--version"], capture_output=True, text=True, check=False
        )
        expected = f"zoli {version}"
        if reported.returncode != 0 or reported.stdout.strip() != expected:
            print(
                f"package-release: binary reports {reported.stdout.strip()!r}, "
                f"expected {expected!r}; refusing to package",
                file=sys.stderr,
            )
            return 1

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    members = [(f"zoli-{version}-{args.target}/zoli", binary, 0o755)]
    for name in ("LICENSE", "NOTICE"):
        with open(os.path.join(root, name), "rb") as handle:
            members.append((f"zoli-{version}-{args.target}/{name}", handle.read(), 0o644))

    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data, mode in members:
            add_member(archive, name, data, mode, args.source_date_epoch)
    compressed = gzip.compress(buffer.getvalue(), compresslevel=9, mtime=args.source_date_epoch)

    os.makedirs(args.out_dir, exist_ok=True)
    archive_name = f"zoli-{version}-{args.target}.tar.gz"
    archive_path = os.path.join(args.out_dir, archive_name)
    with open(archive_path, "wb") as handle:
        handle.write(compressed)
    digest = sha256_hex(compressed)

    # Merge into SHA256SUMS: one sorted entry per file, replaced on rerun.
    sums_path = os.path.join(args.out_dir, "SHA256SUMS")
    entries = {}
    if os.path.exists(sums_path):
        with open(sums_path, encoding="utf-8") as handle:
            for line in handle:
                parts = line.split()
                if len(parts) == 2:
                    entries[parts[1].lstrip("*")] = parts[0]
    entries[archive_name] = digest
    with open(sums_path, "w", encoding="utf-8") as handle:
        for name in sorted(entries):
            handle.write(f"{entries[name]}  {name}\n")

    print(f"{digest}  {archive_name}")
    print(f"wrote {archive_path} ({len(compressed)} bytes) and {sums_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
