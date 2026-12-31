#!/usr/bin/env bash
# ci/no-custom-crypto.sh — Fail if new code introduces direct crypto usage
#                           outside the designated security modules.
#
# AGT's crypto belongs in:
#   agent-governance-python/agent-mesh/  (identity, encryption, trust)
#   agent-governance-rust/src/crypto/
#   agent-governance-typescript/src/encryption/
#   agent-governance-dotnet/src/Security/
#
# The vendored ACS policy-engine subtree (policy-engine/**) is a third-party
# tree (MIT, (c) responsibleai) with its own crypto modules and upstream
# security review; its SHA-256 content-addressing and identity primitives are
# governed upstream, so it is exempted here the same way it is exempted from
# the repo license-header gate.
#
# Everything else should use the SDK's public API, not raw primitives.
#
# Per-file exemptions: credential_vault.py/.ts (sanctioned secret stores),
# agt-policies/.../cli/_migrate_resolution/build.py (writes a non-security SHA-256
# content checksum of a generated rego bundle, asserted by its tests), and
# agent-os/.../event_sink.py (sanctioned audit-event HMAC signer that produces
# tamper-evident signed CloudEvents; parallels the existing agent-os
# mcp_message_signer.py HMAC replay-protection primitive).
# The Gov-Substrate example uses standard-library SHA-256 for evidence and
# hmac.compare_digest for credential checks. Only its exact existing import
# lines below are exempt; other crypto imports in those files still fail.
set -euo pipefail

BASE_REF="${1:-origin/main}"

# Patterns that indicate direct crypto usage
CRYPTO_PATTERNS=(
  'from cryptography'
  'from Crypto\.'
  'import hashlib'
  'import hmac'
  'crypto\.subtle'
  'crypto\.createHash'
  'crypto\.createHmac'
  'crypto\.createSign'
  'crypto\.createCipher'
  'use ring::'
  'use ed25519_dalek'
  'use x25519_dalek'
  'use sha2::'
  'use hmac::'
  'use aes_gcm::'
  'System\.Security\.Cryptography'
  'crypto/ed25519'
  'crypto/aes'
  'crypto/hmac'
  'golang\.org/x/crypto'
)

# Paths where crypto is allowed
ALLOWED_PATHS=(
  'agent-governance-python/agent-mesh/'
  'agent-governance-rust/src/'
  'agent-governance-typescript/src/encryption/'
  'agent-governance-dotnet/src/'
  'agent-governance-golang/'
  'policy-engine/'
)

PATTERN=$(IFS='|'; echo "${CRYPTO_PATTERNS[*]}")

# Get added lines from non-allowed paths
ADDED=$(git diff "$BASE_REF"...HEAD --diff-filter=ACMR -U0 -- \
  '*.py' '*.ts' '*.rs' '*.cs' '*.go' \
  ':!agent-governance-python/agent-mesh/**' \
  ':!agent-governance-rust/**' \
  ':!agent-governance-typescript/src/encryption/**' \
  ':!agent-governance-dotnet/**' \
  ':!agent-governance-golang/**' \
  ':!policy-engine/**' \
  ':!agent-governance-python/agent-os/src/agent_os/credential_vault.py' \
  ':!agent-governance-python/agent-os/src/agent_os/event_sink.py' \
  ':!agent-governance-python/agt-policies/src/agt/cli/_migrate_resolution/build.py' \
  ':!agent-governance-typescript/src/credential-vault.ts' \
  ':!*test*' ':!*spec*' ':!ci/no-custom-crypto.sh' \
  | awk '
      /^diff --git / { file = ""; in_hunk = 0 }
      /^@@/ { in_hunk = 1 }
      !in_hunk && /^\+\+\+ b\// { file = substr($0, 7) }
      $0 == "+import hashlib" && (file == "examples/gov-substrate/bridge.py" ||
        file == "examples/gov-substrate/receiver.py" ||
        file == "examples/gov-substrate/run_proof.py" ||
        file == "examples/gov-substrate/substrate_service.py" ||
        file == "examples/gov-substrate/worker.py") { next }
      $0 == "+import hmac" && file == "examples/gov-substrate/substrate_service.py" { next }
      { print }
    ' \
  | { grep -E '^\+[^+]' || [ "$?" -eq 1 ]; })

if [ -z "$ADDED" ]; then
  echo "✅ no-custom-crypto: no new lines outside crypto modules"
  exit 0
fi

HITS=$(echo "$ADDED" | grep -E "$PATTERN" || true)

if [ -n "$HITS" ]; then
  echo "❌ no-custom-crypto: direct crypto usage found outside designated modules:"
  echo "$HITS"
  echo ""
  echo "Fix: use the SDK's public crypto API, or move this code into the appropriate security module."
  exit 1
fi

echo "✅ no-custom-crypto: no unauthorized crypto usage"
