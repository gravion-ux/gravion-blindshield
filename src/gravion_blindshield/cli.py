"""blindshield command-line interface."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .common import check_budgets, sha256_hex
from .equivalence import (deobfuscate_name, verify_js_equivalence,
                          verify_python_equivalence)
from .jsprotect import protect_js
from .pyprotect import protect_python


def _cmd_protect(args: argparse.Namespace) -> int:
    with open(args.input, "rb") as fh:
        original = fh.read()
    source = original.decode("utf-8")
    protect = {p.strip() for p in args.protect.split(",") if p.strip()} \
        if args.protect else None
    allow = {p.strip() for p in args.allow.split(",") if p.strip()} \
        if args.allow else None
    if args.input.endswith(".py"):
        protected, mapping = protect_python(source, seed=args.seed,
                                            protect=protect, allowlist=allow)
    elif args.input.endswith((".js", ".mjs", ".cjs")):
        protected, mapping = protect_js(source, seed=args.seed,
                                        protect=protect, allowlist=allow)
    else:
        print("error: only .py and .js inputs are supported", file=sys.stderr)
        return 2
    protected_bytes = protected.encode("utf-8")
    budget = check_budgets(original, protected_bytes, max_growth=args.budget)
    manifest = {
        "tool": "gravion-blindshield",
        "tool_version": __version__,
        "input": os.path.basename(args.input),
        "original_sha256": sha256_hex(original),
        "protected_sha256": sha256_hex(protected_bytes),
        "watermark": mapping["watermark"],
        "protected_functions": mapping["protected"],
        "budget": budget,
    }
    with open(args.out, "wb") as fh:
        fh.write(protected_bytes)
    with open(args.out + ".manifest.json", "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2)
    with open(args.out + ".mapping.json", "w", encoding="utf-8") as fh:
        json.dump(mapping, fh, indent=2)
    print(f"protected {args.input} -> {args.out} "
          f"(growth {budget['growth_ratio']:.1%}, budget {args.budget:.0%})")
    if not budget["within_budget"]:
        print("error: overhead budget exceeded", file=sys.stderr)
        return 1
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    with open(args.cases, encoding="utf-8") as fh:
        cases = json.load(fh)
    if args.original.endswith(".py"):
        result = verify_python_equivalence(args.original, args.protected, cases)
    else:
        result = verify_js_equivalence(args.original, args.protected, cases)
    print(json.dumps(result, indent=2))
    return 0 if result["equivalent"] else 1


def _cmd_deobfuscate(args: argparse.Namespace) -> int:
    with open(args.mapping, encoding="utf-8") as fh:
        mapping = json.load(fh)
    found = deobfuscate_name(mapping, args.name)
    if found is None:
        print("not found")
        return 1
    print(found)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="blindshield",
        description="Blind protection with equivalence proof and overhead budgets.")
    parser.add_argument("--version", action="version",
                        version=f"blindshield {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    pro = sub.add_parser("protect", help="protect marked functions in a .py or .js file")
    pro.add_argument("input")
    pro.add_argument("--out", required=True)
    pro.add_argument("--seed", type=int, default=None,
                     help="reproducible seed for CI builds")
    pro.add_argument("--protect", help="comma-separated function names to protect")
    pro.add_argument("--allow", help="comma-separated identifiers never renamed")
    pro.add_argument("--budget", type=float, default=0.35,
                     help="max size growth ratio (default 0.35)")
    pro.set_defaults(func=_cmd_protect)

    ver = sub.add_parser("verify", help="run original vs protected on golden cases")
    ver.add_argument("original")
    ver.add_argument("protected")
    ver.add_argument("--cases", required=True, help="JSON list of {function, args}")
    ver.set_defaults(func=_cmd_verify)

    deo = sub.add_parser("deobfuscate", help="map a protected name back to its original")
    deo.add_argument("mapping")
    deo.add_argument("name")
    deo.set_defaults(func=_cmd_deobfuscate)

    args = parser.parse_args(argv)
    return args.func(args)
