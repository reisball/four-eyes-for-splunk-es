#!/usr/bin/env python3
"""Bounded current-tree publication hygiene and local Markdown link check.

This is not a Git-history audit or a complete secret scanner. Run from a Git
checkout before exporting only the reviewed tree into a fresh public repository.
"""
import re
import subprocess
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]


def main():
    names = subprocess.check_output(
        ['git', 'ls-files', '--cached', '--others', '--exclude-standard', '-z'],
        cwd=ROOT,
    ).decode().split('\0')
    errors = []
    patterns = [
        ('private endpoint', re.compile(r'(?:https?://[^\s/]+\.(?:dyndns\.org|internal)\b|192\.168\.\d+\.\d+)')),
        ('private IPv4 URL', re.compile(r'https?://(?:10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)\b')),
        ('JWT credential', re.compile(r'\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b')),
        ('operator home path', re.compile(r'/(?:home|Users)/[A-Za-z0-9_.-]+/')),
        ('private key', re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----')),
        ('GitHub credential', re.compile(r'\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b')),
    ]
    checked = 0
    for name in sorted(set(filter(None, names))):
        path = ROOT / name
        if path.is_symlink():
            errors.append(name + ': symlink not permitted in public export')
            continue
        if not path.exists():
            continue
        data = path.read_bytes()
        if b'\x00' in data or path.suffix.lower() in {'.png', '.jpg', '.jpeg', '.gif'}:
            continue  # Binary media needs separate human/visual review.
        text = data.decode('utf-8')
        checked += 1
        for label, pattern in patterns:
            if pattern.search(text):
                errors.append(name + ': ' + label)
        if path.suffix == '.json' and re.search(r'"visibleText"\s*:', text):
            errors.append(name + ': raw UI text must not be published')
        if path.suffix == '.md':
            for target in re.findall(r'!?\[[^\]]*\]\(([^\s)]+)(?:\s+"[^"]*")?\)', text):
                parsed = urlsplit(target.strip('<>'))
                if parsed.scheme or parsed.netloc or not parsed.path:
                    continue
                candidate = (path.parent / unquote(parsed.path)).resolve()
                if not candidate.is_relative_to(ROOT) or not candidate.exists():
                    errors.append(name + ': broken/escaping local link ' + target)
    for name in ['LICENSE', 'NOTICE']:
        if (ROOT / name).read_bytes() != (ROOT / 'app/four_eyes_for_splunk_es' / name).read_bytes():
            errors.append(name + ': root/app copy mismatch')
    if errors:
        raise SystemExit('\n'.join(errors))
    print('Public source checks passed: %d text files; local links and license copies. Binary media/history require separate review.' % checked)


if __name__ == '__main__':
    main()
