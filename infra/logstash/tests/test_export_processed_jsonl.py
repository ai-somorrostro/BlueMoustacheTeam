import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from export_processed_jsonl import parse_cpe_23


class ParseCpe23Tests(unittest.TestCase):
    def test_splits_escaped_colons_without_breaking_components(self):
        parsed = parse_cpe_23(
            r"cpe:2.3:a:hiroyuki_oyama:dbd\:\:mysqlpp:0.03:*:*:*:*:*:*:*"
        )

        self.assertEqual(
            parsed,
            {
                "fabricante": "hiroyuki_oyama",
                "producto": "dbd::mysqlpp",
                "version_producto": "0.03",
            },
        )

    def test_keeps_vendor_specific_version_strings(self):
        parsed = parse_cpe_23(
            r"cpe:2.3:a:vendor:product:10.0.26100.8655:*:*:*:*:*:*:*"
        )

        self.assertEqual(parsed["version_producto"], "10.0.26100.8655")

    def test_rejects_malformed_non_null_criteria(self):
        with self.assertRaises(ValueError):
            parse_cpe_23("cpe:2.3:a:vendor:product")

    def test_null_criteria_produces_null_components(self):
        self.assertEqual(
            parse_cpe_23(None),
            {"fabricante": None, "producto": None, "version_producto": None},
        )


if __name__ == "__main__":
    unittest.main()
