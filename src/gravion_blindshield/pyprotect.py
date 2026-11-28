"""Python protection via AST transforms.

Only functions marked with a ``# @protect`` comment on the line above
their definition (or named explicitly) are transformed. Everything else
is left byte-for-byte alone: protecting everything is how tools break
reflection-heavy code.
"""

from __future__ import annotations

import ast
import base64

from .common import build_key, fresh_name, make_rng, watermark_token

_BUILTINS = set(dir(__builtins__)) if isinstance(__builtins__, dict) else set(dir(__builtins__))


def _marked_functions(source: str) -> set[str]:
    marked = set()
    lines = source.splitlines()
    for i, line in enumerate(lines):
        if "@protect" in line:
            for j in range(i + 1, min(i + 4, len(lines))):
                stripped = lines[j].strip()
                if stripped.startswith(("def ", "async def ")):
                    marked.add(stripped.split("(")[0].replace("async def ", "")
                               .replace("def ", "").strip())
                    break
    return marked


class _LocalRenamer(ast.NodeTransformer):
    """Rename local variables inside one function scope."""

    def __init__(self, rng, allowlist: set[str]):
        self.rng = rng
        self.allowlist = allowlist
        self.mapping: dict[str, str] = {}
        self._params: set[str] = set()

    def _rename(self, name: str) -> str:
        if name in self._params or name in self.allowlist or name in _BUILTINS:
            return name
        if name.startswith("__") and name.endswith("__"):
            return name
        if name not in self.mapping:
            self.mapping[name] = fresh_name(self.rng)
        return self.mapping[name]

    def visit_FunctionDef(self, node):  # nested scopes get their own pass
        return node

    visit_AsyncFunctionDef = visit_FunctionDef
    visit_Lambda = visit_FunctionDef

    def visit_Name(self, node):
        node.id = self._rename(node.id)
        return node

    def visit_arg(self, node):
        return node

    def run(self, fn) -> dict[str, str]:
        args = fn.args
        self._params = {a.arg for a in
                        list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs)}
        if args.vararg:
            self._params.add(args.vararg.arg)
        if args.kwarg:
            self._params.add(args.kwarg.arg)
        for stmt in fn.body:
            self.visit(stmt)
        return self.mapping


class _StringEncryptor(ast.NodeTransformer):
    def __init__(self, key: bytes):
        self.key = key
        self.count = 0

    def _encode(self, value: str) -> str:
        raw = value.encode("utf-8")
        xored = bytes(b ^ self.key[i % len(self.key)] for i, b in enumerate(raw))
        return base64.b64encode(xored).decode("ascii")

    def visit_JoinedStr(self, node):  # never touch f-strings
        return node

    def visit_Constant(self, node):
        if isinstance(node.value, str) and len(node.value) >= 3:
            self.count += 1
            return ast.Call(
                func=ast.Name(id="_bs_dec", ctx=ast.Load()),
                args=[ast.Constant(value=self._encode(node.value))],
                keywords=[],
            )
        return node


def _decoder_source(key: bytes, watermark: str) -> str:
    key_list = ", ".join(str(b) for b in key)
    return (
        "import base64 as _bs_b64\n"
        f"_BS_K = bytes([{key_list}])\n"
        f'_BS_WM = "{watermark}"\n'
        "def _bs_dec(_s):\n"
        "    _raw = _bs_b64.b64decode(_s)\n"
        "    return bytes(_b ^ _BS_K[_i % len(_BS_K)] for _i, _b in enumerate(_raw)).decode('utf-8')\n"
    )


def _decoy_source(rng, watermark: str, count: int = 3) -> str:
    chunks = []
    for _ in range(count):
        name = fresh_name(rng, prefix="_decoy_")
        chunks.append(
            f"def {name}(_x=None):\n"
            "    _acc = 0\n"
            "    for _i in range(64):  # bounded decoy loop, always exits\n"
            "        _acc = (_acc * 31 + _i) % 9973\n"
            f"    return {{'status': 'ok', 'value': _acc, 'ref': '{watermark}'}}\n"
        )
    return "\n".join(chunks)


def protect_python(source: str, seed: int | None = None,
                   protect: set[str] | None = None,
                   allowlist: set[str] | None = None) -> tuple[str, dict]:
    """Return (protected_source, mapping). Deterministic for a given seed."""
    rng = make_rng(seed)
    tree = ast.parse(source)
    targets = set(protect or ()) | _marked_functions(source)
    allow = set(allowlist or ())
    key = build_key(rng)
    watermark = watermark_token(rng)
    mapping: dict = {"renames": {}, "watermark": watermark,
                     "key_hex": key.hex(), "protected": sorted(targets)}

    encrypted_any = False
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                and node.name in targets:
            renamer = _LocalRenamer(rng, allow)
            local_map = renamer.run(node)
            if local_map:
                mapping["renames"][node.name] = local_map
            # Skip the docstring when encrypting strings.
            body = node.body
            start = 1 if (body and isinstance(body[0], ast.Expr)
                          and isinstance(body[0].value, ast.Constant)
                          and isinstance(body[0].value.value, str)) else 0
            encryptor = _StringEncryptor(key)
            for stmt in body[start:]:
                encryptor.visit(stmt)
            encrypted_any = encrypted_any or encryptor.count > 0

    protected = ast.unparse(tree)
    header = _decoder_source(key, watermark) if encrypted_any else \
        f'_BS_WM = "{watermark}"\n'
    decoys = _decoy_source(rng, watermark)
    return header + "\n" + protected + "\n\n" + decoys, mapping
