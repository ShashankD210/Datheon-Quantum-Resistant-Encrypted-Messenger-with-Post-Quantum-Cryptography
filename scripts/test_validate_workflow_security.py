"""Regression tests for the GitHub Actions workflow security validator."""
from pathlib import Path
import tempfile
import unittest

from validate_workflow_security import validate_workflow, validate_directory


class WorkflowSecurityTests(unittest.TestCase):
    def write_workflow(self, directory: Path, content: str) -> Path:
        path = directory / "ci.yml"
        path.write_text(content, encoding="utf-8")
        return path

    def test_accepts_sha_pinned_actions_and_local_actions(self):
        with tempfile.TemporaryDirectory() as temp:
            path = self.write_workflow(
                Path(temp),
                """name: test
permissions:
  contents: read
jobs:
  test:
    steps:
      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567
      - uses: ./.github/actions/local
""",
            )
            self.assertEqual(validate_workflow(path), [])

    def test_rejects_mutable_tag_reference(self):
        with tempfile.TemporaryDirectory() as temp:
            path = self.write_workflow(
                Path(temp),
                """name: test
permissions:
  contents: read
jobs:
  test:
    steps:
      - uses: actions/checkout@v4
""",
            )
            errors = validate_workflow(path)
            self.assertEqual(len(errors), 1)
            self.assertIn("full 40-character", errors[0])

    def test_requires_explicit_read_only_top_level_permissions(self):
        with tempfile.TemporaryDirectory() as temp:
            path = self.write_workflow(
                Path(temp),
                """name: test
jobs:
  test:
    steps:
      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567
""",
            )
            self.assertTrue(any("top-level permissions" in e for e in validate_workflow(path)))


    def test_rejects_additional_top_level_write_permission(self):
        with tempfile.TemporaryDirectory() as temp:
            path = self.write_workflow(
                Path(temp),
                """name: test
permissions:
  contents: read
  actions: write
jobs:
  test:
    steps:
      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567
""",
            )
            self.assertTrue(any("top-level permissions" in e for e in validate_workflow(path)))

    def test_rejects_inline_or_broad_top_level_permissions(self):
        with tempfile.TemporaryDirectory() as temp:
            path = self.write_workflow(
                Path(temp),
                """name: test
permissions: write-all
jobs:
  test:
    steps:
      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567
""",
            )
            self.assertTrue(any("top-level permissions" in e for e in validate_workflow(path)))

    def test_rejects_mutable_reusable_workflow_reference(self):
        with tempfile.TemporaryDirectory() as temp:
            path = self.write_workflow(
                Path(temp),
                """name: caller
permissions:
  contents: read
jobs:
  reusable:
    uses: org/shared-workflows/.github/workflows/build.yml@main
""",
            )
            errors = validate_workflow(path)
            self.assertTrue(any("full 40-character" in e for e in errors))

    def test_directory_checks_every_workflow_file(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            self.write_workflow(
                directory,
                """name: test
permissions:
  contents: read
jobs:
  test:
    steps:
      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567
""",
            )
            (directory / "release.yaml").write_text(
                """name: release
permissions:
  contents: read
jobs:
  release:
    steps:
      - uses: actions/upload-artifact@v4
""",
                encoding="utf-8",
            )
            errors = validate_directory(directory)
            self.assertTrue(any("release.yaml" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
