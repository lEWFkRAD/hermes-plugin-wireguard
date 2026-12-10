"""Standalone runner for the wireguard plugin tests.

Run: python test_parse.py  (or pytest)
"""

import importlib.util
import os

HERE = os.path.dirname(os.path.abspath(__file__))
SUITE_PATH = os.path.join(HERE, "tests", "test_wireguard.py")

spec = importlib.util.spec_from_file_location("test_wireguard_suite", SUITE_PATH)
suite = importlib.util.module_from_spec(spec)
spec.loader.exec_module(suite)

if __name__ == "__main__":
    suite.run_all()
    print("ALL TESTS PASSED")
