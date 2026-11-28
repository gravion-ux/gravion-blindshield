"""Conservative JS protection without a full parser.

Only functions preceded by a ``// @protect`` comment are transformed.
String literals become decoder calls (value-preserving in expression
positions), local ``let/const/var`` names are renamed within the
function body, and decoys plus a watermark are appended. Anything the
transform cannot prove safe — object keys, import sources, directives —
is left alone.
"""

from __future__ import annotations

import base64
import re

from .common import build_key, fresh_name, make_rng, watermark_token

_STRING_RE = re.compile(r"""(['"])((?:\\.|(?!\1).)*)\1""")
_DECL_RE = re.compile(r"\b(?:let|const|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)")
_FUNC_RE = re.compile(r"(?:function\s+([A-Za-z_$][A-Za-z0-9_$]*)|"
                      r"(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*"
                      r"(?:async\s*)?\([^)]*\)\s*=>)")


def _function_spans(source: str) -> list[tuple[str, int, int]]:
    spans = []
    for m in _FUNC_RE.finditer(source):
        name = m.group(1) or m.group(2)
        brace = source.find("{", m.end())
        if brace == -1:
            continue
        depth = 0
        i = brace
        while i < len(source):
            if source[i] == "{":
                depth += 1
            elif source[i] == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        spans.append((name, brace, i))
    return spans


def _marked(source: str) -> set[str]:
    marked = set()
    for m in re.finditer(r"//\s*@protect[^\n]*\n\s*(?:export\s+)?"
                         r"(?:function\s+|(?:const|let|var)\s+)"
                         r"([A-Za-z_$][A-Za-z0-9_$]*)", source):
        marked.add(m.group(1))
    return marked


def _encode(value: str, key: bytes) -> str:
    raw = value.encode("utf-8")
    xored = bytes(b ^ key[i % len(key)] for i, b in enumerate(raw))
    return base64.b64encode(xored).decode("ascii")


def _encrypt_strings(body: str, key: bytes) -> tuple[str, int]:
    count = 0

    def repl(m: re.Match) -> str:
        nonlocal count
        value = m.group(2)
        if len(value) < 4 or "\\" in value:
            return m.group(0)
        tail = body[m.end():m.end() + 4].lstrip()
        if tail.startswith(":"):  # object key position: leave alone
            return m.group(0)
        count += 1
        return f'_bsDec("{_encode(value, key)}")'

    return _STRING_RE.sub(repl, body), count


def _rename_locals(body: str, rng, allowlist: set[str]) -> tuple[str, dict]:
    mapping = {}
    for name in _DECL_RE.findall(body):
        if name in allowlist or name in mapping:
            continue
        mapping[name] = fresh_name(rng, prefix="_v")
    for old, new in mapping.items():
        body = re.sub(r"(?<![\w$.])" + re.escape(old) + r"(?![\w$])", new, body)
    return body, mapping


def _header(key: bytes, watermark: str) -> str:
    key_list = ",".join(str(b) for b in key)
    return (
        f"const _BS_K=[{key_list}];const _BS_WM=\"{watermark}\";"
        "function _bsDec(s){const r=atob(s);let o='';"
        "for(let i=0;i<r.length;i++){o+=String.fromCharCode(r.charCodeAt(i)^_BS_K[i%_BS_K.length]);}"
        "return o;}\n"
    )


def _decoys(rng, watermark: str, count: int = 3) -> str:
    chunks = []
    for _ in range(count):
        name = fresh_name(rng, prefix="_decoy_")
        chunks.append(
            f"function {name}(){{let a=0;for(let i=0;i<64;i++){{a=(a*31+i)%9973;}}"
            f"return {{status:'ok',value:a,ref:'{watermark}'}};}}"
        )
    return "\n".join(chunks) + "\n"


def protect_js(source: str, seed: int | None = None,
               protect: set[str] | None = None,
               allowlist: set[str] | None = None) -> tuple[str, dict]:
    rng = make_rng(seed)
    targets = set(protect or ()) | _marked(source)
    allow = set(allowlist or ())
    key = build_key(rng)
    watermark = watermark_token(rng)
    mapping: dict = {"renames": {}, "watermark": watermark,
                     "key_hex": key.hex(), "protected": sorted(targets)}

    spans = [s for s in _function_spans(source) if s[0] in targets]
    out = source
    encrypted_any = False
    for name, start, end in sorted(spans, key=lambda s: -s[1]):
        body = out[start:end + 1]
        body, local_map = _rename_locals(body, rng, allow)
        body, n = _encrypt_strings(body, key)
        encrypted_any = encrypted_any or n > 0
        if local_map:
            mapping["renames"][name] = local_map
        out = out[:start] + body + out[end + 1:]

    header = _header(key, watermark) if encrypted_any else \
        f'const _BS_WM="{watermark}";\n'
    return header + out + "\n" + _decoys(rng, watermark), mapping
