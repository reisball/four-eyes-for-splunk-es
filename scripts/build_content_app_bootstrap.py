#!/usr/bin/env python3
"""Build the one-time stable ES content-app namespace deterministically."""

import argparse
import gzip
import hashlib
import io
from pathlib import Path
import tarfile


ROOT = Path(__file__).resolve().parents[1]
APP_ID = "DA-four_eyes_for_splunk_es"
VERSION = "0.10.3"


def archive():
    app_conf = (
        "[install]\n"
        "is_configured = 1\n"
        "state = enabled\n\n"
        "[ui]\n"
        "is_visible = false\n"
        "label = Four Eyes Detections\n\n"
        "[launcher]\n"
        "author = Four Eyes for Splunk ES\n"
        "description = Stable ES-versioned target namespace for Four Eyes.\n"
        "version = %s\n\n"
        "[id]\n"
        "name = %s\n"
        "version = %s\n"
    ) % (VERSION, APP_ID, VERSION)
    files = {
        "default/app.conf": app_conf.encode("utf-8"),
        "default/data/ui/nav/default.xml": b"<nav/>\n",
        "default/savedsearches.conf": b"# Four Eyes creates versioned detections through the ES editor API.\n",
        "metadata/default.meta": (
            "[]\n"
            "access = read : [ * ], write : [ admin, sc_admin ]\n"
            "export = none\n\n"
            "[savedsearches]\n"
            "export = system\n"
        ).encode("utf-8"),
    }
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as output:
        for name, content in sorted(files.items()):
            info = tarfile.TarInfo("%s/%s" % (APP_ID, name))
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
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "dist" / "DA-four_eyes_for_splunk_es-bootstrap-0.10.3.spl",
    )
    args = parser.parse_args()
    payload = archive()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(payload)
    print("bytes=%d sha256=%s" % (len(payload), hashlib.sha256(payload).hexdigest()))


if __name__ == "__main__":
    main()
