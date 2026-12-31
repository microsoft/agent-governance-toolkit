# Copyright (c) Microsoft Corporation. Licensed under the MIT License.
"""Exercise the crypto gate against real, isolated Git diffs."""

# cspell:ignore gpgsign

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT_PATH = Path(__file__).resolve().parents[2] / "scripts/ci/no-custom-crypto.sh"
BASH = shutil.which("bash")
GIT = shutil.which("git")
if os.name == "nt" and GIT:
    git_bash = Path(GIT).resolve().parents[1] / "bin/bash.exe"
    if git_bash.is_file():
        BASH = str(git_bash)

pytestmark = pytest.mark.skipif(not BASH or not GIT, reason="requires Git and Bash")


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        [GIT, *args], cwd=repo, capture_output=True, encoding="utf-8", check=True
    )


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "user.name", "AGT Test")
    _git(tmp_path, "config", "user.email", "agt-test@example.com")
    _git(tmp_path, "config", "commit.gpgsign", "false")
    _git(tmp_path, "commit", "--allow-empty", "-qm", "base")
    return tmp_path


def _run_gate(
    repo: Path, files: dict[str, str], base: str = "HEAD^"
) -> subprocess.CompletedProcess[str]:
    for name, content in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "candidate")
    return subprocess.run(
        [BASH, SCRIPT_PATH.as_posix(), base],
        cwd=repo,
        capture_output=True,
        encoding="utf-8",
        check=False,
    )


@pytest.mark.parametrize(
    "filename,statement",
    [
        ("bridge.py", "import hashlib"),
        ("receiver.py", "import hashlib"),
        ("run_proof.py", "import hashlib"),
        ("substrate_service.py", "import hashlib"),
        ("worker.py", "import hashlib"),
        ("substrate_service.py", "import hmac"),
    ],
)
def test_exact_example_import_is_allowed(
    repo: Path, filename: str, statement: str
) -> None:
    result = _run_gate(repo, {f"examples/gov-substrate/{filename}": statement + "\n"})

    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize(
    "path,statement",
    [
        ("examples/other/bridge.py", "import hashlib"),
        ("examples/gov-substrate/extra.py", "import hashlib"),
        ("examples/gov-substrate/nested/bridge.py", "import hashlib"),
        ("examples/gov-substrate/bridge copy.py", "import hashlib"),
        ("examples/gov-substrate/bridge.py", "import hmac"),
        (
            "examples/gov-substrate/substrate_service.py",
            "from cryptography import hashes",
        ),
        ("examples/gov-substrate/bridge.py", "from Crypto.Hash import SHA256"),
        ("examples/gov-substrate/bridge.py", "import hashlib as hashes"),
        ("examples/gov-substrate/bridge.py", "import hashlib, hmac"),
        ("examples/gov-substrate/substrate_service.py", "import hmac as mac"),
        ("examples/gov-substrate/bridge.py", "import hashlib; import hmac"),
        ("examples/other/service.py", "from cryptography import hashes"),
        ("examples/other/service.ts", "crypto.createHash('sha256')"),
    ],
)
def test_other_crypto_stays_blocked(repo: Path, path: str, statement: str) -> None:
    result = _run_gate(repo, {path: statement + "\n"})

    assert result.returncode == 1, result.stdout + result.stderr
    assert "direct crypto usage found" in result.stdout


def test_other_import_in_same_file_stays_blocked(repo: Path) -> None:
    result = _run_gate(
        repo,
        {
            "examples/gov-substrate/bridge.py": "import hashlib\nfrom cryptography import hashes\n"
        },
    )

    assert result.returncode == 1
    assert "+from cryptography import hashes" in result.stdout


def test_exception_does_not_leak_into_another_file(repo: Path) -> None:
    result = _run_gate(
        repo,
        {
            "examples/gov-substrate/bridge.py": "import hashlib\n",
            "examples/other/bridge.py": "import hashlib\n",
        },
    )

    assert result.returncode == 1
    assert "+import hashlib" in result.stdout


def test_added_text_cannot_spoof_an_allowed_file_header(repo: Path) -> None:
    result = _run_gate(
        repo,
        {
            "examples/other/bridge.py": "++ b/examples/gov-substrate/bridge.py\nimport hashlib\n"
        },
    )

    assert result.returncode == 1
    assert "+import hashlib" in result.stdout


@pytest.mark.parametrize(
    "path",
    [
        "agent-governance-python/agent-mesh/src/agentmesh/identity/example.py",
        "policy-engine/example.py",
        "agent-governance-python/agent-os/src/agent_os/credential_vault.py",
    ],
)
def test_existing_exemptions_are_preserved(repo: Path, path: str) -> None:
    result = _run_gate(repo, {path: "import hashlib\nimport hmac\n"})

    assert result.returncode == 0, result.stdout + result.stderr


def test_non_crypto_change_passes(repo: Path) -> None:
    result = _run_gate(repo, {"examples/other/bridge.py": "import json\n"})

    assert result.returncode == 0, result.stdout + result.stderr


def test_complete_example_candidate_passes(repo: Path) -> None:
    example = SCRIPT_PATH.parents[2] / "examples" / "gov-substrate"
    files = {
        f"examples/gov-substrate/{path.name}": path.read_text(encoding="utf-8")
        for path in example.glob("*.py")
    }
    assert files

    result = _run_gate(repo, files)

    assert result.returncode == 0, result.stdout + result.stderr


def test_diff_failure_is_not_reported_as_clean(repo: Path) -> None:
    result = _run_gate(
        repo, {"examples/other/bridge.py": "import json\n"}, base="missing-ref"
    )

    assert result.returncode != 0
    assert "no unauthorized crypto usage" not in result.stdout
    assert "no new lines outside crypto modules" not in result.stdout
