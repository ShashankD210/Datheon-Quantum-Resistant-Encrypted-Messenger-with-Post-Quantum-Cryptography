import copy
import json
import tempfile
import unittest
from pathlib import Path

from validate_assurance_evidence import validate_register


def sample_register():
    return {
        "schema_version": 1,
        "updated_at": "2026-12-31",
        "items": [{
            "id": "review",
            "status": "NOT_COMMISSIONED",
            "owner": None,
            "verifier": None,
            "completed_at": None,
            "reviewed_commit": None,
            "evidence_urls": [],
            "required_evidence": ["Signed independent report"],
        }],
    }


class AssuranceEvidenceTests(unittest.TestCase):
    def test_current_blocked_register_is_valid(self):
        path = Path(__file__).resolve().parents[1] / "security/assurance/evidence-register.json"
        self.assertEqual(validate_register(json.loads(path.read_text(encoding="utf-8"))), [])

    def test_pass_without_evidence_is_rejected(self):
        data = sample_register()
        data["items"][0]["status"] = "PASS"
        self.assertTrue(any("PASS requires" in error for error in validate_register(data)))

    def test_pass_with_complete_evidence_is_accepted(self):
        data = sample_register()
        data["items"][0].update({
            "status": "PASS",
            "owner": "Security owner",
            "verifier": "Independent assessor",
            "completed_at": "2026-12-31",
            "reviewed_commit": "a" * 40,
            "evidence_urls": ["https://example.org/report"],
        })
        self.assertEqual(validate_register(data), [])

    def test_invalid_commit_is_rejected(self):
        data = sample_register()
        data["items"][0].update({
            "status": "PASS", "owner": "Owner", "verifier": "Verifier",
            "completed_at": "2026-12-31", "reviewed_commit": "not-a-sha",
            "evidence_urls": ["https://example.org/report"],
        })
        self.assertTrue(any("reviewed_commit" in error for error in validate_register(data)))

    def test_non_https_evidence_is_rejected(self):
        data = sample_register()
        data["items"][0].update({
            "status": "PASS", "owner": "Owner", "verifier": "Verifier",
            "completed_at": "2026-12-31", "reviewed_commit": "b" * 40,
            "evidence_urls": ["http://example.org/report"],
        })
        self.assertTrue(any("HTTPS" in error for error in validate_register(data)))

    def test_duplicate_ids_are_rejected(self):
        data = sample_register()
        data["items"].append(copy.deepcopy(data["items"][0]))
        self.assertTrue(any("duplicated" in error for error in validate_register(data)))

    def test_unknown_status_is_rejected(self):
        data = sample_register()
        data["items"][0]["status"] = "DONE"
        self.assertTrue(any("allowed status" in error for error in validate_register(data)))


if __name__ == "__main__":
    unittest.main()
