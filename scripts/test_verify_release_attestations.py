"""Unit tests for the release-attestation verification wrapper."""

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from verify_release_attestations import verify_artifacts


class VerifyArtifactsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.archive = Path(self.temp.name) / "source.tar.gz"
        self.sbom = Path(self.temp.name) / "sbom.cdx.json"
        self.archive.write_bytes(b"source")
        self.sbom.write_text('{"bomFormat":"CycloneDX"}', encoding="utf-8")

    def test_verifies_both_artifacts_against_requested_repository(self):
        runner = Mock(return_value=subprocess.CompletedProcess([], 0))
        result = verify_artifacts("acme/datheon", [self.archive, self.sbom],
                                  runner=runner, gh_path="/usr/bin/gh")
        self.assertEqual(result, 0)
        self.assertEqual(runner.call_count, 2)
        runner.assert_any_call(
            ["/usr/bin/gh", "attestation", "verify", str(self.archive), "--repo", "acme/datheon"],
            check=False)
        runner.assert_any_call(
            ["/usr/bin/gh", "attestation", "verify", str(self.sbom), "--repo", "acme/datheon"],
            check=False)

    def test_stops_when_first_attestation_fails(self):
        runner = Mock(return_value=subprocess.CompletedProcess([], 1))
        result = verify_artifacts("acme/datheon", [self.archive, self.sbom],
                                  runner=runner, gh_path="/usr/bin/gh")
        self.assertEqual(result, 1)
        self.assertEqual(runner.call_count, 1)

    def test_rejects_invalid_repository(self):
        runner = Mock()
        result = verify_artifacts("not-a-repository", [self.archive],
                                  runner=runner, gh_path="/usr/bin/gh")
        self.assertEqual(result, 2)
        runner.assert_not_called()

    def test_rejects_missing_artifact(self):
        missing = Path(self.temp.name) / "missing"
        self.assertEqual(verify_artifacts("acme/datheon", [missing],
                                          runner=Mock(), gh_path="/usr/bin/gh"), 2)

    def test_rejects_empty_artifact(self):
        empty = Path(self.temp.name) / "empty"
        empty.touch()
        self.assertEqual(verify_artifacts("acme/datheon", [empty],
                                          runner=Mock(), gh_path="/usr/bin/gh"), 2)

    def test_rejects_symlink_artifact(self):
        link = Path(self.temp.name) / "source-link"
        link.symlink_to(self.archive)
        self.assertEqual(verify_artifacts("acme/datheon", [link],
                                          runner=Mock(), gh_path="/usr/bin/gh"), 2)

    def test_requires_gh_cli(self):
        with patch("verify_release_attestations.shutil.which", return_value=None):
            self.assertEqual(verify_artifacts("acme/datheon", [self.archive],
                                              runner=Mock()), 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
