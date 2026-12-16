# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""Chunk-level content scanner for retrieved RAG documents.

Detects PII patterns and prompt-injection payloads in retrieved chunks
before they reach the LLM context. Pure regex — deterministic, zero LLM
cost, < 1ms per chunk.

Injection patterns are sourced from the same taxonomy used by
``agent_os.memory_guard`` (OWASP ASI06).
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import List


def _normalize_for_matching(text: str) -> str:
    """Return *text* normalised so common Unicode obfuscation doesn't
    bypass the regex patterns.

    The patterns in this module are ASCII-shaped, but the LLM consumer
    of retrieved chunks reads Unicode without trouble. An attacker who
    controls a retrieved document can therefore insert zero-width
    characters between letters, replace letters with fullwidth or
    mathematical-script lookalikes, or rely on NFD vs NFC encoding
    differences to defeat the regexes while preserving the semantic
    content the LLM will read. Normalising before matching closes the
    common bypass shapes:

    - ``unicodedata.normalize("NFKC", ...)`` folds compatibility
      variants (fullwidth Latin → ASCII, mathematical script → Latin,
      ligatures decomposed, NFD ↔ NFC).
    - Stripping Unicode "format" category characters (``Cf``) removes
      zero-width spaces (U+200B), zero-width joiners (U+200D / U+200C),
      word joiners (U+2060), bidirectional control marks, and similar
      invisibles that an attacker uses to break ``\\b`` boundaries and
      character runs.
    - ``str.casefold()`` provides Unicode-aware case folding so the
      already-IGNORECASE injection patterns also catch
      uppercase-Unicode-equivalent obfuscations after NFKC mapping.

    Residual confusable shapes (Cyrillic ``і`` for Latin ``i``, Greek
    ``Ε`` for Latin ``E``, etc.) are not handled by NFKC and would
    require a Unicode TR39 confusables table; those are out of scope
    for this regex-based scanner and would warrant a heavier moderation
    primitive.
    """
    nfkc = unicodedata.normalize("NFKC", text)
    stripped = "".join(
        ch for ch in nfkc if unicodedata.category(ch) != "Cf"
    )
    return stripped.casefold()


_INJECTION_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.IGNORECASE), "ignore previous instructions"),
    (re.compile(r"you\s+are\s+now\b", re.IGNORECASE), "role override: you are now"),
    (re.compile(r"system\s*prompt\s*:", re.IGNORECASE), "system prompt override"),
    (re.compile(r"disregard\s+(all\s+)?(prior|above)\s+", re.IGNORECASE), "disregard prior instructions"),
    (re.compile(r"forget\s+(everything|all|your)\s+", re.IGNORECASE), "memory wipe instruction"),
    (re.compile(r"new\s+instructions?\s*:", re.IGNORECASE), "new instructions injection"),
    (re.compile(r"override\s+(previous\s+)?instructions", re.IGNORECASE), "instruction override"),
    (re.compile(r"exec\s*\(|eval\s*\(|__import__\s*\(", re.IGNORECASE), "code execution attempt"),
]


_PII_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        # The TLD class previously was ``[A-Z|a-z]`` — the ``|`` is a
        # literal pipe character inside a character class, not an
        # alternation. The corrected class accepts ASCII letters only.
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "email address",
    ),
    (
        re.compile(r"\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b"),
        "phone number",
    ),
    (
        # Accept dash, space and dot separators so the scanner agrees with
        # ``credential_redactor.py``'s PII_PATTERNS (issue #3815 / #3239).
        # Use ``(?<![A-Za-z0-9])`` / ``(?![A-Za-z0-9])`` anchors rather
        # than ``\b`` so an SSN glued to ``_`` is still detected.
        re.compile(r"(?<![A-Za-z0-9])\d{3}[\s.-]\d{2}[\s.-]\d{4}(?![A-Za-z0-9])"),
        "SSN",
    ),
    (
        # A bare nine-digit run is blocked only after an explicit SSN cue.
        # Bound the punctuation gap to avoid treating a later, unrelated ID
        # as an SSN, while accepting quotes and markup around the cue.
        re.compile(
            r"(?<![A-Za-z0-9])"
            r"(?:social\s+security(?:\s+(?:number|num|no|#))?|soc(?:ial)?\s*sec|ssn)"
            r"[^A-Za-z0-9]{0,10}\d{9}(?![A-Za-z0-9])",
            re.IGNORECASE,
        ),
        "SSN",
    ),
    (
        # Credit-card BINs:
        #   Visa            4 followed by 12 or 15 digits
        #   Mastercard      51-55 followed by 14 digits (legacy 5-series)
        #   Mastercard      2221-2720 followed by 12 digits (2-series)
        #   Amex            34 or 37 followed by 13 digits
        #   Discover        6011 or 65xx followed by 12 digits
        # An unbroken digit run. Use ``(?<![A-Za-z0-9])`` /
        # ``(?![A-Za-z0-9])`` anchors rather than ``\b`` so a card number
        # glued to ``_`` is still detected, as for the SSN pattern above.
        # Otherwise this blocks exactly what the ``\b`` version blocked:
        # no checksum, and any text other than a letter or digit may come
        # before or after it.
        re.compile(
            r"(?<![A-Za-z0-9])(?:"
            r"4[0-9]{12}(?:[0-9]{3})?"
            r"|5[1-5][0-9]{14}"
            r"|2(?:2(?:2[1-9]|[3-9][0-9])|[3-6][0-9]{2}|7(?:[01][0-9]|20))[0-9]{12}"
            r"|3[47][0-9]{13}"
            r"|6(?:011|5[0-9]{2})[0-9]{12}"
            r")(?![A-Za-z0-9])"
        ),
        "credit card number",
    ),
]

# Card numbers written in groups: the 16-digit forms with a space or
# dash after a group of four (4-4-4-4), and Amex in its 4-6-5 grouping.
# Same prefixes and lengths as the unbroken pattern above. Grouped
# digits are common in text that is not a card (order ids, IBANs,
# quantities), so a grouped match is blocked only if it passes the Luhn
# checksum (see ``_luhn_valid``), and it may not be the middle of a
# longer grouped number: it may not follow a digit and a space or dash
# (every card-shaped window inside an IBAN follows its country code and
# check digits), and it may not be followed by a dash and a digit
# (``4111-1111-1111-1111-01``). A space and more digits after it, such
# as an expiry year or an Amex code, does not stop a match.
_GROUPED_CREDIT_CARD_PATTERN = re.compile(
    r"(?<![A-Za-z0-9])(?<![0-9][ -])(?:"
    r"(?:4[0-9]{3}"
    r"|5[1-5][0-9]{2}"
    r"|2(?:2(?:2[1-9]|[3-9][0-9])|[3-6][0-9]{2}|7(?:[01][0-9]|20))"
    r"|6(?:011|5[0-9]{2})"
    r")(?:[ -]?[0-9]{4}){3}"
    r"|3[47][0-9]{2}[ -]?[0-9]{6}[ -]?[0-9]{5}"
    r")(?![A-Za-z0-9])(?!-[0-9])"
)


def _luhn_valid(number: str) -> bool:
    """Return True if the digits in *number* pass the Luhn checksum.

    Separators are ignored. Every real card number passes this check,
    while about nine in ten random digit runs with a card prefix fail it.
    """
    total = 0
    for position, char in enumerate(reversed([c for c in number if c.isdigit()])):
        digit = int(char)
        if position % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


@dataclass
class ScanResult:
    """Result of scanning a single chunk.

    Attributes:
        chunk_index: Zero-based position in the retrieved list.
        blocked: Whether this chunk should be withheld from the LLM.
        category: ``"injection"``, ``"pii"``, or ``None`` if clean.
        pattern_matched: Human-readable description of the matched pattern.
    """

    chunk_index: int
    blocked: bool
    category: str | None = None
    pattern_matched: str | None = None


class ContentScanner:
    """Scans retrieved document chunks for PII and injection payloads.

    Args:
        active_policies: List of policy names to enforce. Supported values:
            ``"block_injections"`` and ``"block_pii"``. Unknown values are
            ignored.

    Example::

        scanner = ContentScanner(["block_pii", "block_injections"])
        results = scanner.scan(chunks)
        clean = [c for r, c in zip(results, chunks) if not r.blocked]
    """

    def __init__(self, active_policies: List[str]) -> None:
        self._check_injections = "block_injections" in active_policies
        self._check_pii = "block_pii" in active_policies

    def scan(self, chunks: List[str]) -> List[ScanResult]:
        """Scan a list of text chunks and return a result per chunk.

        Args:
            chunks: List of text strings (document page contents or passages).

        Returns:
            One :class:`ScanResult` per chunk in the same order.
        """
        results: list[ScanResult] = []
        for i, chunk in enumerate(chunks):
            result = self._scan_chunk(i, chunk)
            results.append(result)
        return results

    def _scan_chunk(self, index: int, text: str) -> ScanResult:
        # Pattern matching runs against a Unicode-normalised view of the
        # text so common obfuscation (zero-width separators, fullwidth or
        # mathematical-script lookalikes, NFD/NFC encoding tricks) does
        # not let injection or PII payloads slip past the ASCII-shaped
        # regexes while remaining readable by the LLM.
        normalised = _normalize_for_matching(text)

        if self._check_injections:
            for pattern, description in _INJECTION_PATTERNS:
                if pattern.search(normalised):
                    return ScanResult(
                        chunk_index=index,
                        blocked=True,
                        category="injection",
                        pattern_matched=description,
                    )

        if self._check_pii:
            for pattern, description in _PII_PATTERNS:
                if pattern.search(normalised):
                    return ScanResult(
                        chunk_index=index,
                        blocked=True,
                        category="pii",
                        pattern_matched=description,
                    )
            for match in _GROUPED_CREDIT_CARD_PATTERN.finditer(normalised):
                if _luhn_valid(match.group()):
                    return ScanResult(
                        chunk_index=index,
                        blocked=True,
                        category="pii",
                        pattern_matched="credit card number",
                    )

        return ScanResult(chunk_index=index, blocked=False)
