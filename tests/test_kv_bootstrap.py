import json
import sys
import types
import unittest
from unittest.mock import patch


for name in ["splunk", "splunk.rest"]:
    sys.modules.setdefault(name, types.ModuleType(name))
sys.modules["splunk"].rest = sys.modules["splunk.rest"]

import four_eyes_runtime


class HttpError(RuntimeError):
    def __init__(self, status, message):
        super().__init__("[HTTP %s] %s" % (status, message))
        self.statusCode = status


class KVBootstrapTests(unittest.TestCase):
    def setUp(self):
        self.repository = four_eyes_runtime.SplunkKVRepository("system-token")

    def test_existing_collections_are_only_read_back(self):
        calls = []

        def request(uri, **kwargs):
            calls.append((uri, kwargs))
            return {}, "[]"

        with patch.object(four_eyes_runtime.splunk_rest, "simpleRequest", side_effect=request, create=True):
            report = self.repository.ensure_collections()

        self.assertEqual(report["ready"], list(four_eyes_runtime.REQUIRED_COLLECTIONS))
        self.assertEqual(report["created"], [])
        self.assertEqual(len(calls), len(four_eyes_runtime.REQUIRED_COLLECTIONS) * 2)
        self.assertTrue(all(call[1]["method"] == "GET" for call in calls))

    def test_missing_definition_is_created_once_then_read_back(self):
        missing = four_eyes_runtime.NONCES
        calls = []

        def request(uri, **kwargs):
            calls.append((uri, kwargs))
            if uri == four_eyes_runtime.kv_config_uri(missing) and kwargs["method"] == "GET":
                raise HttpError(404, "not found")
            return {}, "[]"

        with patch.object(four_eyes_runtime.splunk_rest, "simpleRequest", side_effect=request, create=True):
            report = self.repository.ensure_collections()

        self.assertEqual(report["created"], [missing])
        create_calls = [call for call in calls if call[1]["method"] == "POST"]
        self.assertEqual(len(create_calls), 1)
        self.assertEqual(create_calls[0][0], four_eyes_runtime.kv_config_uri())
        self.assertEqual(create_calls[0][1]["postargs"], {"name": missing, "enforceTypes": "true"})

    def test_concurrent_create_is_accepted_only_after_data_read_back(self):
        missing = four_eyes_runtime.NONCES

        def request(uri, **kwargs):
            if uri == four_eyes_runtime.kv_config_uri(missing) and kwargs["method"] == "GET":
                raise HttpError(404, "not found")
            if uri == four_eyes_runtime.kv_config_uri() and kwargs["method"] == "POST" and kwargs["postargs"]["name"] == missing:
                raise HttpError(409, "already exists")
            return {}, "[]"

        with patch.object(four_eyes_runtime.splunk_rest, "simpleRequest", side_effect=request, create=True):
            report = self.repository.ensure_collections()

        self.assertIn(missing, report["ready"])
        self.assertNotIn(missing, report["created"])

    def test_hidden_or_unmaterialized_data_collection_is_a_clear_503_cause(self):
        hidden = four_eyes_runtime.NONCES

        def request(uri, **kwargs):
            if uri == four_eyes_runtime.kv_uri(hidden):
                raise HttpError(404, "collection not found")
            return {}, "[]"

        with patch.object(four_eyes_runtime.splunk_rest, "simpleRequest", side_effect=request, create=True):
            with self.assertRaises(four_eyes_runtime.KVStorePreflightError) as caught:
                self.repository.ensure_collections()

        self.assertEqual(caught.exception.collection, hidden)
        self.assertEqual(caught.exception.status_code, 404)
        self.assertIn("hidden", str(caught.exception))

    def test_bootstrap_permission_failure_is_distinguished_from_missing_data(self):
        missing = four_eyes_runtime.NONCES

        def request(uri, **kwargs):
            if uri == four_eyes_runtime.kv_config_uri(missing) and kwargs["method"] == "GET":
                raise HttpError(404, "not found")
            if uri == four_eyes_runtime.kv_config_uri() and kwargs["method"] == "POST" and kwargs["postargs"]["name"] == missing:
                raise HttpError(403, "forbidden")
            return {}, "[]"

        with patch.object(four_eyes_runtime.splunk_rest, "simpleRequest", side_effect=request, create=True):
            with self.assertRaises(four_eyes_runtime.KVStorePreflightError) as caught:
                self.repository.ensure_collections()

        self.assertEqual(caught.exception.collection, missing)
        self.assertEqual(caught.exception.status_code, 403)
        self.assertIn("could not be created idempotently", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
