# gravion-blindshield

Blind protection for Python and JS with **proof**: copiers see decoy
loops and encrypted strings, while the owner gets an equivalence report
showing the protected build behaves identically.

## Honest limits

Anything shipped to a browser or device can be extracted by a determined
attacker. BlindShield does not create secrecy — it raises copying cost,
watermarks leaked copies, and proves the protected build still works.
Keep real secrets server-side.

## How it works

- **Selective protection.** Only functions marked with `# @protect`
  (Python) or `// @protect` (JS), or named with `--protect`, are
  transformed. Everything else is left alone — protecting everything is
  how tools break reflection-heavy code.
- **Transforms.** Local identifier renaming (parameters and allowlisted
  names are never renamed), per-build-key string encryption, decoy
  functions with bounded loops, and a per-build watermark token.
- **Per-build randomization.** Keys, names, decoys and watermarks change
  per build; pass `--seed` for reproducible CI builds.
- **Equivalence harness.** `blindshield verify` runs original and
  protected code on the same golden inputs and fails on any output diff.
- **Overhead budgets.** Size growth is measured on every build and the
  build fails past the budget (default 35%).
- **Owner recovery.** Every build emits a manifest (hashes, budget,
  watermark) and a private mapping file; `blindshield deobfuscate`
  maps protected names in stack traces back to originals.

## Install

```bash
pip install .
```

Zero runtime dependencies; Python 3.9+. JS equivalence checks use
`node` when available and are skipped cleanly otherwise.

## Usage

```bash
# mark functions with # @protect (Python) or // @protect (JS), then:
blindshield protect app.py --out app_prot.py --seed 42
blindshield verify app.py app_prot.py --cases cases.json
blindshield deobfuscate app_prot.py.mapping.json _vabc12345
```

`cases.json` is a list of `{"function": "name", "args": [...]}` golden
calls. Keep `*.mapping.json` private — it is the owner's recovery key.

## Development

```bash
python -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE). Security policy: [SECURITY.md](SECURITY.md).

Built by Priyanshu Kumar Thakur.
