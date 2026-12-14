"""The sdist manifest must keep shipping the security policy and the synthetic fixtures."""

from pathlib import Path

ROOT = Path(__file__).parent.parent


def test_manifest_includes_the_security_policy_and_the_tests():
    manifest = (ROOT / "MANIFEST.in").read_text(encoding="utf-8").splitlines()
    assert "include SECURITY.md" in manifest
    assert "include CHANGELOG.md" in manifest
    assert "graft tests" in manifest
    assert (ROOT / "SECURITY.md").is_file()
    assert (ROOT / "CHANGELOG.md").is_file()
