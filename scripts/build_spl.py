#!/usr/bin/env python3
"""Build the Four Eyes Splunk app deterministically and reject generated artifacts."""
import argparse
import gzip
import hashlib
import io
from pathlib import Path
import tarfile

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app" / "four_eyes_for_splunk_es"
CACHE_SUFFIXES = {".pyc", ".pyo"}
EXCLUDED_DIRS = {"__pycache__", ".git", ".pytest_cache", ".venv", "node_modules"}


def app_files():
    files = []
    for path in APP.rglob("*"):
        relative = path.relative_to(APP)
        if any(part in EXCLUDED_DIRS for part in relative.parts):
            raise ValueError("Generated or development directory is not packageable: %s" % relative)
        if path.is_dir():
            continue
        if path.suffix in CACHE_SUFFIXES:
            raise ValueError("Compiled Python is not packageable: %s" % relative)
        if not path.is_file() or path.is_symlink():
            raise ValueError("Only regular source files are packageable: %s" % relative)
        files.append((relative.as_posix(), path.read_bytes()))
    return sorted(files)


def archive(files):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as output:
        for name, content in files:
            info = tarfile.TarInfo("four_eyes_for_splunk_es/" + name)
            info.size = len(content)
            info.mode = 0o644
            info.mtime = 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            output.addfile(info, io.BytesIO(content))
    compressed = io.BytesIO()
    with gzip.GzipFile(fileobj=compressed, mode="wb", filename="", mtime=0) as output:
        output.write(raw.getvalue())
    return compressed.getvalue()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=ROOT / "dist" / "four_eyes_for_splunk_es-0.10.3.spl")
    args = parser.parse_args()
    files = app_files()
    payload = archive(files)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(payload)
    print("files=%d bytes=%d sha256=%s" % (len(files), len(payload), hashlib.sha256(payload).hexdigest()))


if __name__ == "__main__":
    main()
