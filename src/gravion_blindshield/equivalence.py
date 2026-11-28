"""Equivalence harness and owner recovery helpers.

The harness runs original and protected code on the same golden inputs
and diffs the outputs. A protected build that changes behaviour fails
the build — that proof is the product.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import os

_RUNNER = """
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("mod", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
cases = json.loads(sys.argv[2])
out = []
for case in cases:
    fn = getattr(mod, case["function"])
    try:
        out.append({"ok": True, "value": fn(*case.get("args", []))})
    except Exception as exc:
        out.append({"ok": False, "error": type(exc).__name__})
print(json.dumps(out, default=str))
"""


def _run_python_module(path: str, cases: list[dict]) -> list[dict]:
    proc = subprocess.run(
        [sys.executable, "-c", _RUNNER, path, json.dumps(cases)],
        capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        raise RuntimeError(f"runner failed for {path}: {proc.stderr.strip()[:300]}")
    return json.loads(proc.stdout.strip().splitlines()[-1])


def verify_python_equivalence(original_path: str, protected_path: str,
                              cases: list[dict]) -> dict:
    original = _run_python_module(original_path, cases)
    protected = _run_python_module(protected_path, cases)
    diffs = []
    for i, (a, b) in enumerate(zip(original, protected)):
        if a != b:
            diffs.append({"case": i, "original": a, "protected": b})
    return {"equivalent": not diffs, "cases": len(cases), "diffs": diffs}


def verify_js_equivalence(original_path: str, protected_path: str,
                          cases: list[dict]) -> dict:
    node = shutil.which("node")
    if node is None:
        return {"equivalent": None, "cases": len(cases), "diffs": [],
                "skipped": "node not installed"}
    runner = (
        "const fs=require('fs');"
        "function load(p){const src=fs.readFileSync(p,'utf8');"
        "const mod={exports:{}};const fn=new Function('module','exports',src+"
        "';module.exports={'+process.argv[4]+'};');fn(mod,mod.exports);return mod.exports;}"
        "const a=load(process.argv[2]);const b=load(process.argv[3]);"
        "const cases=JSON.parse(process.argv[5]);const diffs=[];"
        "cases.forEach((c,i)=>{const ra=a[c.function](...c.args);"
        "const rb=b[c.function](...c.args);"
        "if(JSON.stringify(ra)!==JSON.stringify(rb))diffs.push({case:i,original:ra,protected:rb});});"
        "console.log(JSON.stringify({diffs}));"
    )
    names = ",".join(sorted({c["function"] for c in cases}))
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as fh:
        fh.write(runner)
        runner_path = fh.name
    try:
        proc = subprocess.run(
            [node, runner_path, original_path, protected_path, names,
             json.dumps(cases)],
            capture_output=True, text=True, timeout=30)
    finally:
        os.unlink(runner_path)
    if proc.returncode != 0:
        raise RuntimeError(f"node runner failed: {proc.stderr.strip()[:300]}")
    diffs = json.loads(proc.stdout.strip().splitlines()[-1])["diffs"]
    return {"equivalent": not diffs, "cases": len(cases), "diffs": diffs}


def deobfuscate_name(mapping: dict, protected_name: str) -> str | None:
    for fn, renames in mapping.get("renames", {}).items():
        for original, renamed in renames.items():
            if renamed == protected_name:
                return f"{fn}:{original}"
    return None


def deobfuscate_text(mapping: dict, text: str) -> str:
    """Rewrite renamed identifiers in a stack trace back to originals."""
    pairs = []
    for renames in mapping.get("renames", {}).values():
        for original, renamed in renames.items():
            pairs.append((renamed, original))
    for renamed, original in sorted(pairs, key=lambda p: -len(p[0])):
        text = text.replace(renamed, original)
    return text
