import argparse
import sys
import re
from dataclasses import dataclass
from typing import Literal, ClassVar

from rich.console import Console
from rich.table import Table

Confidence = Literal["high", "medium", "low"]


@dataclass(frozen=True, slots=True)
class HashCandidate:
    """One possible identification of a hash string."""
    algorithm: str
    confidence: Confidence
    reason: str

    PREFIX_RULES: ClassVar[list[tuple[str, str, str]]] = [
        ("$argon2id$", "Argon2id", "modern PHC string, current standard"),
        ("$argon2i$", "Argon2i", "PHC format variant"),
        ("$2a$", "bcrypt", "bcrypt format"),
        ("$2b$", "bcrypt", "bcrypt format"),
        ("$2y$", "bcrypt", "bcrypt format"),
    ]


HEX_CHARSET: frozenset[str] = frozenset("0123456789abcdefABCDEF")
_HEX_UPPER_CHARSET: frozenset[str] = frozenset("0123456789ABCDEF")

HEX_LENGTH_RULES: dict[int, list[str]] = {
    16:  ["MySQL323", "CRC-64"],
    32:  ["MD5", "NTLM", "MD4", "RIPEMD-128"],
    40:  ["SHA-1", "RIPEMD-160"],
    56:  ["SHA-224"],
    64:  ["SHA-256", "RIPEMD-256"],   # ✅ 32 bytes → 64 hex chars
    96:  ["SHA-384"],                 # ✅ 48 bytes → 96 hex chars
    128: ["SHA-512", "SHA-512/256"],  # ✅ 64 bytes → 128 hex chars
}


def _is_hex(text: str) -> bool:
    return bool(text) and all(c in HEX_CHARSET for c in text)


_MYSQL5_HEX_BODY_LENGTH = 40
_MYSQL5_TOTAL_LENGTH = _MYSQL5_HEX_BODY_LENGTH + 1


def _is_mysql5(text: str) -> bool:
    if len(text) != _MYSQL5_TOTAL_LENGTH or not text.startswith("*"):
        return False
    body = text[1:]
    return all(c in _HEX_UPPER_CHARSET for c in body)


_DESCRYPT_CHARSET: frozenset[str] = frozenset(
    "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)
_DESCRYPT_TOTAL_LENGTH = 13


def _is_descrypt(text: str) -> bool:
    return (
        len(text) == _DESCRYPT_TOTAL_LENGTH
        and all(c in _DESCRYPT_CHARSET for c in text)
    )


def identify(raw_input: str) -> list[HashCandidate]:
    text = raw_input.strip().strip("'\"")

    if not text:
        return []

    for prefix, algorithm, note in HashCandidate.PREFIX_RULES:
        if text.startswith(prefix):
            return [
                HashCandidate(
                    algorithm=algorithm,
                    confidence="high",
                    reason=f"prefix `{prefix}` — {note}",
                )
            ]

    if "::" in text and text.count(":") >= 4:
        parts = text.split(":")

        if len(parts) >= 6 and len(parts[4]) == 32 and _is_hex(parts[4]):
            return [
                HashCandidate(
                    algorithm="NetNTLMv2",
                    confidence="high",
                    reason="NetNTLMv2 format",
                )
            ]

        if len(parts) >= 6 and len(parts[3]) == 48 and _is_hex(parts[3]):
            return [
                HashCandidate(
                    algorithm="NetNTLMv1",
                    confidence="high",
                    reason="NetNTLMv1 format",
                )
            ]

    if _is_mysql5(text):
        return [
            HashCandidate(
                algorithm="MySQL5",
                confidence="high",
                reason="MySQL5 format",
            )
        ]

    if _is_descrypt(text):
        return [
            HashCandidate(
                algorithm="DES crypt",
                confidence="medium",
                reason="DES crypt format",
            )
        ]

    if _is_hex(text):
        algorithms = HEX_LENGTH_RULES.get(len(text), [])
        candidates: list[HashCandidate] = []

        for index, algorithm in enumerate(algorithms):
            confidence: Confidence = "medium" if index == 0 else "low"

            label = (
                "most likely candidate at this length"
                if index == 0
                else "also possible at this length"
            )

            candidates.append(
                HashCandidate(
                    algorithm=algorithm,
                    confidence=confidence,
                    reason=label,
                )
            )

        return candidates

    if text.startswith("$"):
        rest = text[1:]
        if "$" in rest:
            algo_name = rest.split("$", 1)[0]
            if algo_name and all(c.isalnum() or c in "-_" for c in algo_name):
                return [
                    HashCandidate(
                        algorithm=f"PHC string ({algo_name})",
                        confidence="medium",
                        reason="PHC string format",
                    )
                ]

    if text.count(".") == 2 and text.startswith("eyJ"):
        return [
            HashCandidate(
                algorithm="JWT (not a hash)",
                confidence="medium",
                reason="JWT format",
            )
        ]

    if len(text) > 8 and re.match(r'^[A-Za-z0-9+/]+={0,2}$', text):
        return [
            HashCandidate(
                algorithm="Base64 blob (not a hash)",
                confidence="medium",
                reason="Base64 blob format",
            )
        ]

    return []


def _build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="hashid", description="Hash identifier")
    parser.add_argument("hash", help="The hash string to identify")
    parser.add_argument("--top", "-n", type=int, default=5)
    return parser


def _render_table(raw_input, candidates, console) -> None:
    table = Table(title=f"Candidates for: {raw_input.strip()}")

    table.add_column("algorithm", style="bold white", no_wrap=True)
    table.add_column("confidence", no_wrap=True)
    table.add_column("reason", style="dim")

    confidence_colors: dict[Confidence, str] = {
        "high": "green",
        "medium": "yellow",
        "low": "cyan",
    }

    for candidate in candidates:
        color = confidence_colors[candidate.confidence]
        table.add_row(
            candidate.algorithm,
            f"[{color}]{candidate.confidence}[/{color}]",
            candidate.reason,
        )

    console.print(table)


def main() -> int:
    parser = _build_argument_parser()
    args = parser.parse_args()
    console = Console()

    candidates = identify(args.hash)

    if not candidates:
        console.print("[red]No identification possible.[/red]")
        return 1

    trimmed = candidates[:args.top]
    _render_table(args.hash, trimmed, console)

    if trimmed[0].confidence == "high":
        console.print("\n[dim]Next step: try the matching cracker[/dim]")

    return 0


if __name__ == "__main__":
    sys.exit(main())