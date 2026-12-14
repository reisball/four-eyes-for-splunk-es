"""Offline regressions for public-source and operator-tool boundaries."""
import contextlib
import importlib.util
import io
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / (name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class PublicationToolsTest(unittest.TestCase):
    def test_hygiene_rejects_credentials_and_private_urls_not_versions(self):
        mod = load('check_public_source')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'app/four_eyes_for_splunk_es').mkdir(parents=True)
            for name in ['LICENSE', 'NOTICE']:
                (root / name).write_text('fixture')
                (root / 'app/four_eyes_for_splunk_es' / name).write_text('fixture')
            sample = root / 'sample.txt'
            with patch.object(mod, 'ROOT', root), patch.object(mod.subprocess, 'check_output', return_value=b'sample.txt\0'):
                for value in ['https://' + '10.2.3.4', 'https://' + '172.31.2.3', 'eyJ' + 'a' * 10 + '.' + 'b' * 12 + '.' + 'c' * 12]:
                    sample.write_text(value)
                    with self.subTest(value=value[:8]), self.assertRaises(SystemExit):
                        mod.main()
                sample.write_text('Splunk 10.6.1.1; ES 8.8.0')
                with contextlib.redirect_stdout(io.StringIO()):
                    mod.main()

    def test_operator_validation_precedes_network_and_normalizes_origin(self):
        session = types.SimpleNamespace(headers={})
        def no_network(*args, **kwargs):
            self.fail('validation must not make a network call')
        session.request = no_network
        with patch.dict('sys.modules', {'requests': types.SimpleNamespace(Session=lambda: session)}):
            mod = load('verify_systemstatus')
        with tempfile.TemporaryDirectory() as tmp:
            output = str(Path(tmp) / 'proof.json')
            for url in ['http://example.org', 'https://user@example.org', 'https://example.org/path', 'https://example.org?x=y', 'https://example.org#fragment']:
                stderr = io.StringIO()
                with patch.dict('os.environ', {'SPLUNK_API_TOKEN': 'offline-fixture-only'}, clear=True), patch('sys.argv', ['verify', '--url', url, '--expected-user', 'fixture', '--output', output]), contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as raised:
                    mod.main()
                self.assertEqual(raised.exception.code, 2)
                self.assertIn('--url must be a credential-free HTTPS origin', stderr.getvalue())
            stderr = io.StringIO()
            with patch.dict('os.environ', {'SPLUNK_API_TOKEN': 'offline-fixture-only'}, clear=True), patch('sys.argv', ['verify', '--url', 'https://example.org', '--expected-user', 'fixture', '--output', str(ROOT / 'should-not-exist.json')]), contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as raised:
                mod.main()
            self.assertEqual(raised.exception.code, 2)
            self.assertIn('--output must be outside the repository', stderr.getvalue())
            for url in ['https://example.org?', 'https://example.org#', 'https://example.org/']:
                with patch('sys.argv', ['verify', '--url', url, '--expected-user', 'fixture', '--output', output]), patch.dict('os.environ', {}, clear=True), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    mod.main()
                self.assertEqual(mod.BASE, 'https://example.org')
            self.assertFalse(Path(output).exists())
