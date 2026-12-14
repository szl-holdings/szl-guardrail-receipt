"""Offline tests for the reusable installed-wheel version contract."""
import importlib.metadata as metadata
import importlib.machinery as machinery
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from python_version_contract import verify


class WheelContractTests(unittest.TestCase):
    def exercise(self, expected, actual, in_record, *, record=True, outside=False,
                 changed_origin=False, import_error=False):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "site-packages"
            package = root / "example_pkg"
            info = root / "example_pkg-1.0.0.dist-info"
            package.mkdir(parents=True)
            info.mkdir()
            origin = package / "__init__.py"
            origin.write_text("", encoding="utf-8")
            if outside:
                origin = Path(td) / "shadow.py"
                origin.write_text("", encoding="utf-8")
            version_line = "" if expected is None else f"Version: {expected}\n"
            (info / "METADATA").write_text("Name: example-pkg\n" + version_line,
                                           encoding="utf-8")
            if record:
                row = "example_pkg/__init__.py,,\n" if in_record else "another.py,,\n"
                (info / "RECORD").write_text(row, encoding="utf-8")
            d = metadata.Distribution.at(info)
            spec = machinery.ModuleSpec("example_pkg", loader=None, origin=str(origin))
            module = SimpleNamespace(__file__=str(origin if not changed_origin else info / "METADATA"))
            if actual is not None:
                module.__version__ = actual
            with patch("python_version_contract.metadata.distribution", return_value=d), \
                 patch("python_version_contract.importlib.util.find_spec", return_value=spec), \
                 patch("python_version_contract.importlib.import_module", return_value=module,
                       side_effect=ImportError() if import_error else None) as load:
                result = verify("example-pkg", "example_pkg")
                if not in_record or outside or not record or not expected:
                    load.assert_not_called()
                return result

    def test_worker_cases(self):
        # Independently adjudicated synthetic Kimi/Nemotron cases; a conflicting
        # incorrect model label was rejected rather than becoming an oracle.
        cases = [
            ("1.0.0", "1.0.0", True, True),
            ("1.0.0", "2.0.0", True, False),
            ("1.0.0", None, True, False),
            ("1.0.0", "1.0.0", False, False),
            (None, "1.0.0", True, False),
            ("1.2.3", "1.2.3", True, True),
            ("1.2.3", "1.2.4", True, False),
            ("1.2.3", "", True, False),
            ("", "1.2.3", True, False),
            ("1.2.3", "1.2.3", False, False),
            ("1.2.3", "1.2.3.dev0", True, False),
        ]
        for expected, actual, recorded, ok in cases:
            with self.subTest(expected=expected, actual=actual, recorded=recorded):
                self.assertEqual(self.exercise(expected, actual, recorded)[0], ok)

    def test_missing_distribution(self):
        with patch("python_version_contract.metadata.distribution",
                   side_effect=metadata.PackageNotFoundError("example-pkg")):
            self.assertEqual(verify("example-pkg", "example_pkg"),
                             (False, "DISTRIBUTION_NOT_INSTALLED"))

    def test_missing_record(self):
        self.assertEqual(self.exercise("1", "1", True, record=False),
                         (False, "WHEEL_RECORD_MISSING"))

    def test_external_import_rejected_before_execution(self):
        self.assertEqual(self.exercise("1", "1", True, outside=True),
                         (False, "IMPORT_OUTSIDE_DISTRIBUTION_ROOT"))

    def test_import_origin_changed(self):
        self.assertEqual(self.exercise("1", "1", True, changed_origin=True),
                         (False, "IMPORT_ORIGIN_CHANGED"))

    def test_import_failure(self):
        self.assertEqual(self.exercise("1", "1", True, import_error=True),
                         (False, "RUNTIME_IMPORT_FAILED"))

    def test_invalid_names(self):
        self.assertEqual(verify("example-pkg", "../example"),
                         (False, "INVALID_EXPLICIT_PACKAGE_NAMES"))


if __name__ == "__main__":
    unittest.main()
