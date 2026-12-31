"""Tests for strict release-tag validation."""

import unittest

from validate_release_tag import is_valid_release_tag


class ReleaseTagTests(unittest.TestCase):
    def test_accepts_valid_semver_tags(self):
        for tag in (
            "v0.0.0",
            "v1.2.3",
            "v10.20.30",
            "v1.2.3-rc.1",
            "v1.2.3-alpha",
            "v1.2.3+build.7",
            "v1.2.3-rc.1+build.7",
            "v1.2.3-01alpha",
        ):
            with self.subTest(tag=tag):
                self.assertTrue(is_valid_release_tag(tag))

    def test_rejects_malformed_or_non_semver_tags(self):
        for tag in (
            "",
            "v1",
            "v1.2",
            "1.2.3",
            "release-1.2.3",
            "v01.2.3",
            "v1.02.3",
            "v1.2.03",
            "v1.2.3-",
            "v1.2.3+",
            "v1.2.3-rc..1",
            "v1.2.3+build..7",
            "v1.2.3-01",
            "v1.2.3/evil",
            "v1.2.3 ",
        ):
            with self.subTest(tag=tag):
                self.assertFalse(is_valid_release_tag(tag))


if __name__ == "__main__":
    unittest.main()
