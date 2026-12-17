import unittest
from app.etl import normalize_indicator

class NormalizeIndicatorTests(unittest.TestCase):
    def test_domain_lowercase_and_trailing_dot(self):
        self.assertEqual(normalize_indicator("domain", "Example.COM."), "example.com")

    def test_ipv4_is_canonical(self):
        self.assertEqual(normalize_indicator("ipv4", "192.0.2.1"), "192.0.2.1")

    def test_invalid_hash_is_rejected(self):
        with self.assertRaises(ValueError):
            normalize_indicator("hash", "not-a-hash")

if __name__ == "__main__":
    unittest.main()
