import base64
import hashlib
import json
from pathlib import Path
import plistlib
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import ca_limiter as ca


class PolicyFormats(unittest.TestCase):
    def test_native_values_and_pinning(self):
        values = ca.policy(["EXAMPLE.test.", "пример.рф", "example.test"])
        item, = values[ca.CONSTRAINED]
        self.assertEqual(hashlib.sha256(base64.b64decode(item["certificate"])).hexdigest(),
                         "d26d2d0231b7c39f92cc738512ba54103519e4405d68b5bd703e9788ca8ecf31")
        self.assertEqual(item["constraints"]["permitted_dns_names"], ["example.test", "xn--e1afmkfd.xn--p1ai"])
        self.assertEqual(item["constraints"]["permitted_cidrs"], ["192.0.2.1/32", "2001:db8::1/128"])
        for browser in ca.LINUX:
            self.assertEqual(json.loads(ca.render("linux", browser, values)), values)
        for browser, domain in ca.MAC.items():
            obj = plistlib.loads(ca.render("macos", browser, values))
            payload, = obj["PayloadContent"]
            prefs, = payload["PayloadContent"][domain]["Forced"]
            self.assertEqual(prefs["mcx_preference_settings"], values)
            self.assertIs(prefs["mcx_preference_settings"][ca.PLATFORM], False)

    def test_bad_input(self):
        for value in ("", "*.test", "example..test", "127.0.0.1", "xn--", "a/test", "https://host.test"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                ca.dns_names([value])

    def test_distributed_profiles(self):
        for browser in ca.MAC:
            path = ca.HERE / "profiles" / "macos" / f"{browser}.mobileconfig"
            self.assertEqual(path.read_bytes().replace(b"\r\n", b"\n"), ca.render("macos", browser, ca.policy([])))


if __name__ == "__main__":
    unittest.main()
