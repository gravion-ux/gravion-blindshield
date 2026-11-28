"""Shared helpers: seeded randomness, keys, watermarks, budgets."""

from __future__ import annotations

import hashlib
import random
import string


def make_rng(seed: int | None) -> random.Random:
    return random.Random(seed)


def build_key(rng: random.Random, length: int = 16) -> bytes:
    return bytes(rng.randrange(256) for _ in range(length))


def watermark_token(rng: random.Random) -> str:
    alphabet = string.ascii_lowercase + string.digits
    return "bs-" + "".join(rng.choice(alphabet) for _ in range(16))


def fresh_name(rng: random.Random, prefix: str = "_v") -> str:
    alphabet = string.ascii_lowercase + string.digits
    return prefix + "".join(rng.choice(alphabet) for _ in range(8))


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def size_growth(original: bytes, protected: bytes) -> float:
    if not original:
        return 0.0
    return (len(protected) - len(original)) / len(original)


def check_budgets(original: bytes, protected: bytes,
                  max_growth: float = 0.35) -> dict:
    growth = size_growth(original, protected)
    return {
        "original_bytes": len(original),
        "protected_bytes": len(protected),
        "growth_ratio": round(growth, 4),
        "max_growth": max_growth,
        "within_budget": growth <= max_growth,
    }
