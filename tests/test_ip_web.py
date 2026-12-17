from threading import Event
import unittest
from unittest.mock import patch

from alt import core
from alt.core import ip_web


class IpWebTests(unittest.TestCase):
    def test_browser_and_configured_api_run_in_parallel_and_keep_both(self):
        response = ip_web.observation("https://www.virustotal.com/", "captured", "Public", lines=["AS15169"])
        query = {"type": "ip", "value": "8.8.8.8", "sources": ["virustotal"]}
        api_started = Event()

        def collect(*args):
            if not api_started.wait(2):
                raise AssertionError("API did not start while the browser was running")
            return {"virustotal": response}

        with patch.object(ip_web, "lookup", side_effect=collect) as browser:
            def fetch(*args, **kwargs):
                api_started.set()
                return {"data": {"attributes": {"last_analysis_stats": {
                    "malicious": 1, "suspicious": 0, "harmless": 5, "undetected": 4,
                }}}}

            with patch.object(core, "fetch", side_effect=fetch):
                item, = core.lookup(query, {ip_web.SETTING: "true", "VIRUSTOTAL_API_KEY": "fixture"})["results"]
        browser.assert_called_once_with("8.8.8.8", ["virustotal"])
        self.assertTrue(item["ok"])
        self.assertEqual(item["report"]["fields"]["Malicioso"], 1)
        self.assertEqual(item["web"]["lines"], ["AS15169"])

    def test_web_only_source_and_api_only_provider(self):
        query = {"type": "ip", "value": "8.8.8.8", "sources": ["rdap", "abuseipdb"]}
        page = ip_web.observation("https://client.rdap.org/", "captured", "Public", lines=["Network"])
        with patch.object(ip_web, "read_batch", return_value={"rdap": page}) as batch:
            abuse, rdap = core.lookup(query, {ip_web.SETTING: "true"})["results"]
        self.assertEqual(set(batch.call_args.args[0]), {"rdap"})
        self.assertFalse(abuse["ok"])
        self.assertEqual(abuse["web"]["status"], "api_only")
        self.assertTrue(rdap["ok"])
        self.assertEqual(rdap["web"]["lines"], ["Network"])

    def test_private_and_demo_addresses_do_not_launch_browser(self):
        with patch.object(ip_web, "lookup") as browser:
            with self.assertRaises(core.InputError):
                core.lookup({"type": "ip", "value": "10.0.0.1", "sources": "all"}, {ip_web.SETTING: "true"})
            core.lookup({"type": "ip", "value": "203.0.113.42", "sources": "all", "demo": True},
                        {ip_web.SETTING: "true"})
        browser.assert_not_called()
        self.assertFalse(ip_web.is_public_ip("::ffff:10.0.0.1"))
        self.assertFalse(ip_web.is_public_ip("224.1.2.3"))

    def test_capture_rejects_generic_pages_and_bounds_evidence(self):
        url = "https://ipinfo.io/8.8.8.8"
        self.assertIsNone(ip_web.capture_text("ipinfo", "8.8.8.8", url, "Pricing\n8.8.8.8"))
        self.assertIsNone(ip_web.capture_text("ipinfo", "8.8.8.8", url, "IP address summary information\n18.8.8.8"))
        raw = "IP address summary information\n8.8.8.8\nAS\u202e15169\n" + "\n".join(map(str, range(600)))
        result = ip_web.capture_text("ipinfo", "8.8.8.8", url, raw)
        self.assertEqual(result["lines"][2], "AS 15169")
        self.assertEqual(len(result["lines"]), ip_web.MAX_LINES)
        self.assertTrue(result["truncated"])

    def test_browser_failure_preserves_api_evidence(self):
        query = {"type": "ip", "value": "8.8.8.8", "sources": ["abuseipdb"]}
        fields = {"abuseConfidenceScore": 73, "totalReports": 189, "numDistinctUsers": 29}
        with patch.object(ip_web, "lookup", side_effect=RuntimeError), patch.object(
            core, "fetch", return_value={"data": fields}
        ):
            item, = core.lookup(query, {ip_web.SETTING: "true", "ABUSEIPDB_API_KEY": "fixture"})["results"]
        self.assertTrue(item["ok"])
        self.assertEqual(item["report"]["fields"]["Confiança de abuso"], "73%")
        self.assertEqual(item["web"]["status"], "unavailable")
