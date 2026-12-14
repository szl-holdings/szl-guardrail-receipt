#!/usr/bin/env python3
"""Verify runtime version parity against an installed wheel, in a clean venv.

Run from outside the checkout with Python -I, after installing the wheel.
Use only with packages that explicitly promise a top-level __version__.
"""
import argparse
import importlib
import importlib.metadata as metadata
import importlib.util
import json
from pathlib import Path
import sys


def verify(dist_name: str, import_name: str) -> tuple[bool, str]:
    if not dist_name.strip() or not import_name.isidentifier():
        return False, "INVALID_EXPLICIT_PACKAGE_NAMES"
    try:
        dist = metadata.distribution(dist_name)
    except metadata.PackageNotFoundError:
        return False, "DISTRIBUTION_NOT_INSTALLED"
    expected = dist.metadata.get("Version")
    if not isinstance(expected, str) or not expected.strip():
        return False, "MISSING_DISTRIBUTION_VERSION"
    # An editable install or an absent RECORD cannot certify a wheel.
    if not dist.read_text("RECORD") or not dist.files:
        return False, "WHEEL_RECORD_MISSING"
    root = Path(dist.locate_file("")).resolve()
    try:
        spec = importlib.util.find_spec(import_name)
        if spec is None or not spec.origin:
            return False, "IMPORT_ORIGIN_UNKNOWN"
        origin = Path(spec.origin).resolve(strict=True)
    except (ImportError, OSError, ValueError):
        return False, "IMPORT_ORIGIN_UNKNOWN"
    if not origin.is_relative_to(root):
        return False, "IMPORT_OUTSIDE_DISTRIBUTION_ROOT"
    recorded = {Path(dist.locate_file(f)).resolve() for f in dist.files}
    if origin not in recorded:
        return False, "IMPORT_NOT_IN_WHEEL_RECORD"
    # Import only after checking the top-level origin against RECORD.
    try:
        module = importlib.import_module(import_name)
        actual_origin = getattr(module, "__file__", None)
        if not actual_origin or Path(actual_origin).resolve(strict=True) != origin:
            return False, "IMPORT_ORIGIN_CHANGED"
        actual = getattr(module, "__version__", None)
    except Exception:
        return False, "RUNTIME_IMPORT_FAILED"
    if not isinstance(actual, str) or not actual.strip():
        return False, "RUNTIME_VERSION_MISSING"
    if actual != expected:
        return False, "VERSION_MISMATCH"
    return True, "INSTALLED_WHEEL_VERSION_PARITY"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("distribution")
    parser.add_argument("import_name")
    args = parser.parse_args(argv)
    try:
        ok, reason = verify(args.distribution, args.import_name)
    except Exception as exc:
        print(json.dumps({"status": "ERROR", "reason": type(exc).__name__}))
        return 2
    print(json.dumps({"status": "PASS" if ok else "FAIL", "reason": reason}))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
