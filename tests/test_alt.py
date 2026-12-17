import io
import json
import os
import unittest
from unittest.mock import patch

from alt import core, reports
from alt.server import application


class CoreTests(unittest.TestCase):
    def test_demo_and_validation(self):
        query = dict(type="ip", value="203.0.113.42", sources="all", demo=True)
        self.assertEqual(len(core.lookup(query, {})["results"]), 6)
        with self.assertRaises(core.InputError):
            core.lookup(dict(query, value="192.168.277.1"), {})

    def test_all_adapters_and_provider_failures(self):
        fixtures = {
            "virustotal": ("www.virustotal.com/api/v3/ip_addresses/", {
                "data": {"attributes": {"last_analysis_stats":
                    dict(malicious=1, suspicious=0, harmless=3, undetected=2)}}}),
            "abuseipdb": ("api.abuseipdb.com/api/v2/check?", {
                "data": dict(abuseConfidenceScore=70, totalReports=3, numDistinctUsers=2)}),
            "greynoise": ("api.greynoise.io/v3/community/", dict(noise=False, riot=True)),
            "otx": ("otx.alienvault.com/api/v1/indicators/IPv4/", {"pulse_info": {"count": 2}}),
            "threatfox": ("threatfox-api.abuse.ch/api/v1/", {"query_status": "no_result"}),
            "urlhaus": ("urlhaus-api.abuse.ch/v1/host/", {"query_status": "ok", "url_count": "1"}),
        }

        def response(url, _headers, **_kwargs):
            for path, data in fixtures.values():
                if url.startswith("https://" + path):
                    return data
            raise AssertionError(url)

        query = dict(type="ip", value="8.8.8.8", sources="all")
        keys = {engine.key: "fixture" for engine in core.ENGINES}
        with patch("alt.core.fetch", side_effect=response):
            results = core.lookup(query, keys)["results"]
        self.assertTrue(all(r["ok"] for r in results))
        self.assertEqual(len(results), 6)
        self.assertEqual(results[0]["report"]["alert"]["tone"], "red")
        self.assertEqual(results[4]["report"]["fields"]["Correspondências"], 0)
        with patch("alt.core.fetch", side_effect=core.ProviderHTTPError(429)):
            result = core.lookup(dict(query, sources=["otx"]), keys)["results"][0]
        self.assertFalse(result["ok"])
        self.assertIn("429", result["error"])
        self.assertEqual(reports.otx(0)["alert"]["tone"], "grey")



class ServerTests(unittest.TestCase):
    def test_auth_and_status_codes(self):
        app = application(["a" * 32, "b" * 32])

        def request(method, path, body=None, token=None):
            data = json.dumps(body).encode()
            env = {"REQUEST_METHOD": method, "PATH_INFO": path, "wsgi.input": io.BytesIO(data),
                   "CONTENT_LENGTH": str(len(data))}
            if token:
                env["HTTP_AUTHORIZATION"] = f"Bearer {token}"
            status = []
            response = b"".join(app(env, lambda code, _headers: status.append(int(code[:3]))))
            return status[0], json.loads(response)

        self.assertEqual(request("GET", "/health"), (200, {"status": "ok"}))
        self.assertEqual(request("GET", "/v1/sources")[0], 401)
        self.assertEqual(request("GET", "/v1/sources", token="a" * 32)[0], 200)
        query = dict(type="ip", value="203.0.113.42", sources="all", demo=True)
        code, payload = request("POST", "/v1/lookup", query, "b" * 32)
        self.assertEqual(code, 200)
        self.assertEqual(len(payload["results"]), 6)
        self.assertEqual(request("POST", "/v1/lookup", {}, "a" * 32)[0], 400)
        with patch("alt.server.lookup", return_value={"results": [{"ok": False}]}):
            self.assertEqual(request("POST", "/v1/lookup", query, "a" * 32)[0], 502)
