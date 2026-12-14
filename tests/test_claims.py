import copy
import pathlib
import sys
import unittest


BIN = pathlib.Path(__file__).parents[1] / "app" / "four_eyes_for_splunk_es" / "bin"
sys.path.insert(0, str(BIN))

from four_eyes_claims import claim_key, nonce_claim  # noqa: E402


class SharedClaimRepository:
    def __init__(self, records=None):
        self.records = records if records is not None else {}

    def create_claim_once(self, claim):
        key = claim["_key"]
        if key in self.records:
            return self.records[key].get("owner_id") == claim.get("owner_id")
        self.records[key] = copy.deepcopy(claim)
        return True


class ClaimTests(unittest.TestCase):
    def test_nonce_claim_is_globally_create_once_across_repository_instances(self):
        shared = {}
        first = SharedClaimRepository(shared)
        second = SharedClaimRepository(shared)
        nonce = {
            "actor": "alice", "request_id": "", "candidate_hash": "",
            "gate_fingerprint": "fp",
        }
        won = nonce_claim(
            first, "nonce-hash", nonce, "submit", lambda: "now", owner_id="owner-a"
        )
        lost = nonce_claim(
            second, "nonce-hash", nonce, "submit", lambda: "later", owner_id="owner-b"
        )
        self.assertIsNotNone(won)
        self.assertIsNone(lost)
        self.assertEqual(len(shared), 1)
        self.assertEqual(shared[claim_key("nonce", "nonce-hash")]["owner_id"], "owner-a")

    def test_same_owner_can_recover_a_lost_create_response(self):
        shared = {}
        repo = SharedClaimRepository(shared)
        nonce = {"actor": "alice"}
        first = nonce_claim(
            repo, "nonce-hash", nonce, "sync", lambda: "now", owner_id="owner-a"
        )
        recovered = nonce_claim(
            repo, "nonce-hash", nonce, "sync", lambda: "later", owner_id="owner-a"
        )
        self.assertEqual(first["owner_id"], recovered["owner_id"])
        self.assertEqual(len(shared), 1)

    def test_claim_namespaces_do_not_collide(self):
        self.assertNotEqual(claim_key("nonce", "same"), claim_key("request", "same"))


if __name__ == "__main__":
    unittest.main()
