import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from gravion_blindshield.common import check_budgets
from gravion_blindshield.equivalence import (deobfuscate_name, deobfuscate_text,
                                            verify_js_equivalence,
                                            verify_python_equivalence)
from gravion_blindshield.jsprotect import protect_js
from gravion_blindshield.pyprotect import protect_python

PY_SAMPLE = '''
# @protect
def compute_total(price, quantity):
    label = "invoice-total"
    subtotal = price * quantity
    tax = subtotal * 0.18
    return {"label": label, "total": subtotal + tax}


def untouched(value):
    message = "plain-text"
    return message + str(value)
'''

JS_SAMPLE = """
// @protect
function computeTotal(price, quantity) {
  const label = "invoice-total";
  let subtotal = price * quantity;
  let tax = subtotal * 0.18;
  return label + ":" + (subtotal + tax);
}
function untouched(v) { return "plain-text" + v; }
"""


def _write(tmp, name, content):
    path = os.path.join(tmp, name)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)
    return path


class PythonProtectTests(unittest.TestCase):
    def test_marked_function_protected(self):
        protected, mapping = protect_python(PY_SAMPLE, seed=7)
        self.assertIn("compute_total", mapping["protected"])
        self.assertNotIn("invoice-total", protected)
        self.assertIn("_bs_dec(", protected)

    def test_unmarked_function_untouched_strings(self):
        protected, _ = protect_python(PY_SAMPLE, seed=7)
        self.assertIn("plain-text", protected)

    def test_locals_renamed_params_kept(self):
        protected, mapping = protect_python(PY_SAMPLE, seed=7)
        renames = mapping["renames"]["compute_total"]
        self.assertIn("subtotal", renames)
        self.assertNotIn("price", renames)
        self.assertIn("def compute_total(price, quantity):", protected)

    def test_deterministic_seed(self):
        a, _ = protect_python(PY_SAMPLE, seed=42)
        b, _ = protect_python(PY_SAMPLE, seed=42)
        self.assertEqual(a, b)

    def test_different_seed_differs(self):
        a, _ = protect_python(PY_SAMPLE, seed=1)
        b, _ = protect_python(PY_SAMPLE, seed=2)
        self.assertNotEqual(a, b)

    def test_decoys_and_watermark(self):
        protected, mapping = protect_python(PY_SAMPLE, seed=7)
        self.assertIn("_decoy_", protected)
        self.assertIn(mapping["watermark"], protected)

    def test_allowlist(self):
        _, mapping = protect_python(PY_SAMPLE, seed=7, allowlist={"subtotal"})
        self.assertNotIn("subtotal", mapping["renames"].get("compute_total", {}))

    def test_equivalence(self):
        protected, _ = protect_python(PY_SAMPLE, seed=7)
        with tempfile.TemporaryDirectory() as tmp:
            orig = _write(tmp, "orig.py", PY_SAMPLE)
            prot = _write(tmp, "prot.py", protected)
            result = verify_python_equivalence(orig, prot, [
                {"function": "compute_total", "args": [100, 3]},
                {"function": "compute_total", "args": [0, 5]},
                {"function": "untouched", "args": [9]},
            ])
        self.assertTrue(result["equivalent"], result)

    def test_fstring_untouched(self):
        src = '# @protect\ndef greet(name):\n    return f"hello {name}"\n'
        protected, _ = protect_python(src, seed=3)
        self.assertIn("hello", protected)


class JsProtectTests(unittest.TestCase):
    def test_marked_function_protected(self):
        protected, mapping = protect_js(JS_SAMPLE, seed=7)
        self.assertIn("computeTotal", mapping["protected"])
        self.assertNotIn("invoice-total", protected)
        self.assertIn("_bsDec(", protected)

    def test_unmarked_untouched(self):
        protected, _ = protect_js(JS_SAMPLE, seed=7)
        self.assertIn("plain-text", protected)

    def test_locals_renamed(self):
        _, mapping = protect_js(JS_SAMPLE, seed=7)
        self.assertIn("subtotal", mapping["renames"]["computeTotal"])

    def test_object_key_not_encrypted(self):
        src = ("// @protect\nfunction f() {\n"
               "  const cfg = {'long-key-name': 'long-value-here'};\n"
               "  return cfg['long-key-name'];\n}\n")
        protected, _ = protect_js(src, seed=5)
        self.assertIn("'long-key-name':", protected)

    @unittest.skipUnless(shutil.which("node"), "node not installed")
    def test_js_equivalence(self):
        protected, _ = protect_js(JS_SAMPLE, seed=7)
        with tempfile.TemporaryDirectory() as tmp:
            orig = _write(tmp, "orig.js", JS_SAMPLE)
            prot = _write(tmp, "prot.js", protected)
            result = verify_js_equivalence(orig, prot, [
                {"function": "computeTotal", "args": [100, 3]},
                {"function": "untouched", "args": [9]},
            ])
        self.assertTrue(result["equivalent"], result)


class BudgetAndRecoveryTests(unittest.TestCase):
    def test_budget_pass_and_fail(self):
        self.assertTrue(check_budgets(b"x" * 100, b"x" * 120)["within_budget"])
        self.assertFalse(check_budgets(b"x" * 100, b"x" * 200)["within_budget"])

    def test_deobfuscate_name(self):
        _, mapping = protect_python(PY_SAMPLE, seed=7)
        renamed = mapping["renames"]["compute_total"]["subtotal"]
        self.assertEqual(deobfuscate_name(mapping, renamed), "compute_total:subtotal")
        self.assertIsNone(deobfuscate_name(mapping, "nope"))

    def test_deobfuscate_text(self):
        _, mapping = protect_python(PY_SAMPLE, seed=7)
        renamed = mapping["renames"]["compute_total"]["subtotal"]
        out = deobfuscate_text(mapping, f"error in {renamed}")
        self.assertIn("subtotal", out)

    def test_cli_protect_and_verify(self):
        from gravion_blindshield.cli import main
        with tempfile.TemporaryDirectory() as tmp:
            orig = _write(tmp, "mod.py", PY_SAMPLE)
            out = os.path.join(tmp, "mod_prot.py")
            cases = _write(tmp, "cases.json", json.dumps(
                [{"function": "compute_total", "args": [10, 2]}]))
            self.assertEqual(main(["protect", orig, "--out", out,
                                   "--seed", "11", "--budget", "5"]), 0)
            self.assertTrue(os.path.exists(out + ".manifest.json"))
            self.assertTrue(os.path.exists(out + ".mapping.json"))
            self.assertEqual(main(["verify", orig, out, "--cases", cases]), 0)


if __name__ == "__main__":
    unittest.main()
