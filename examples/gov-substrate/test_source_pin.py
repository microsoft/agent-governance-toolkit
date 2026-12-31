# Copyright (c) Microsoft Corporation. Licensed under the MIT License.
"""Reject mismatched external source before constructing a Docker deployment."""

import hashlib

import pytest
import run_proof


@pytest.fixture
def source(tmp_path, monkeypatch):
    path = tmp_path / "src" / "governance_substrate" / "substrate.py"
    path.parent.mkdir(parents=True)
    path.write_bytes(b"pinned external source\n")
    monkeypatch.setattr(
        run_proof,
        "GOV_SOURCE",
        {
            "source_sha256": {
                path.relative_to(tmp_path).as_posix(): hashlib.sha256(
                    path.read_bytes()
                ).hexdigest()
            }
        },
    )
    return tmp_path


def test_exact_source_snapshot_is_accepted(source):
    assert run_proof.verify_gov_source(source) == source.resolve()


@pytest.mark.parametrize("change", ["modified", "missing", "extra"])
def test_source_changes_fail_before_docker(source, monkeypatch, change):
    path = source / "src" / "governance_substrate" / "substrate.py"
    if change == "modified":
        path.write_bytes(b"unapproved source\n")
    elif change == "missing":
        path.unlink()
    else:
        (path.parent / "extra.py").write_bytes(b"unapproved module\n")

    def unexpected_command(*args, **kwargs):
        pytest.fail("source validation must run before Docker")

    monkeypatch.setattr(run_proof, "command", unexpected_command)
    with pytest.raises(
        ValueError, match="pinned published source snapshot is required"
    ):
        run_proof.Deployment(source)


def test_dependency_pin_is_portable_and_explicit():
    pin = run_proof.GOV_SOURCE
    assert pin["schema_version"] == 1
    assert len(pin["commit"]) == 40
    assert int(pin["commit"], 16) > 0
    assert pin["source_status"] == "published commit"
    assert "base_commit" not in pin and "patch_sha256" not in pin
    assert pin["source_sha256"]
    for path, digest in pin["source_sha256"].items():
        assert path.startswith("src/governance_substrate/")
        assert ".." not in path.split("/") and "\\" not in path
        assert len(digest) == 64
