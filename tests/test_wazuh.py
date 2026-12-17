from contextlib import redirect_stdout
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from alt.core import cve_index, wazuh, wazuh_correlation
from alt.server import application


AGENT = {"id": "001", "name": "linux-test", "version": "Wazuh v4.14.0", "status": "active"}
PACKAGE = {"name": "example", "vendor": "Example Inc.", "version": "1.2.3", "type": "npm"}
AFFECTED = {"product": "example", "vendor": "Example Inc.", "collectionURL": "https://registry.npmjs.org",
            "versions": [{"version": "1.2.3", "status": "affected"}]}
CVE = {
    "dataVersion": "5.1.1",
    "cveMetadata": {"cveId": "CVE-2026-1001", "state": "PUBLISHED"},
    "containers": {"cna": {"affected": [AFFECTED]}},
}
TOKEN = "test-key-" * 5


class WazuhTests(TestCase):
    def test_manager_uses_jwt_and_filters_agent(self):
        data = {"data": {"affected_items": [AGENT], "total_affected_items": 1}}
        with patch("alt.core.wazuh.endpoint", return_value=object()), \
             patch("alt.core.wazuh.request", side_effect=["test.jwt.token", data]) as send:
            self.assertEqual(wazuh.Manager({}).agents("001")["agents"], [AGENT])
        self.assertEqual(send.call_args_list[0].args[1:], ("POST", "/security/user/authenticate?raw=true"))
        self.assertEqual(send.call_args_list[1].kwargs["auth"], "Bearer test.jwt.token")

    def test_indexer_scopes_both_agent_field_layouts_and_rejects_wrong_agent(self):
        with patch("alt.core.wazuh.endpoint", return_value=object()), \
             patch("alt.core.wazuh.request") as send:
            indexer = wazuh.Indexer({})
            send.return_value = {"hits": {"total": {"value": 2}, "hits": [
                {"_source": {"agent": {"id": "001"}, "package": PACKAGE}},
                {"_source": {"wazuh.agent.id": "001", "package": PACKAGE}},
            ]}}
            self.assertEqual(indexer.state(wazuh.INVENTORY["packages"], "001")[1], 2)
            body = send.call_args.args[-1]
            clauses = body["query"]["bool"]["filter"][0]["bool"]["should"]
            self.assertEqual(clauses, [{"term": {"wazuh.agent.id": "001"}}, {"term": {"agent.id": "001"}}])
            send.return_value["hits"]["hits"][0]["_source"]["agent"]["id"] = "002"
            with self.assertRaises(wazuh.WazuhError):
                indexer.state(wazuh.INVENTORY["packages"], "001")

    def test_partial_inventory_does_not_imply_no_findings(self):
        def state(index, _identifier):
            if index == wazuh.VULNERABILITIES:
                raise wazuh.WazuhError("unavailable")
            return [], 0, set()

        with patch.object(wazuh.Manager, "__init__", return_value=None), \
             patch.object(wazuh.Manager, "agents", return_value={"agents": [AGENT]}), \
             patch.object(wazuh.Manager, "version", return_value="5.0.0"), \
             patch.object(wazuh.Indexer, "__init__", return_value=None), \
             patch.object(wazuh.Indexer, "state", side_effect=state):
            outcome = wazuh.snapshot("001", {}, detections=True)
        self.assertEqual(outcome["status"], "partial")
        self.assertEqual(outcome["manager_version"], "5.0.0")
        self.assertEqual(outcome["sources"]["vulnerabilities"]["status"], "unavailable")

    def test_correlation_requires_exact_upstream_evidence(self):
        status = wazuh_correlation.correlate
        self.assertEqual(status(PACKAGE, AFFECTED)[0], "ALT_DETECTED")
        self.assertEqual(status(dict(PACKAGE, type="deb"), AFFECTED)[0], "POTENTIALLY_AFFECTED")
        self.assertEqual(status(dict(PACKAGE, version="1.2.3+deb12u1"), AFFECTED)[0], "POTENTIALLY_AFFECTED")
        self.assertEqual(status(PACKAGE, dict(AFFECTED, platforms=["Windows"]))[0], "POTENTIALLY_AFFECTED")
        self.assertEqual(status(dict(PACKAGE, version=None), AFFECTED)[0], "INSUFFICIENT_DATA")
        self.assertIsNone(status(dict(PACKAGE, vendor="Different Inc."), AFFECTED))

    def test_local_index_scan_keeps_wazuh_detection_and_alt_evidence(self):
        with TemporaryDirectory() as temp:
            path = str(Path(temp) / "index.sqlite")
            with cve_index.open_index(path, write=True) as db, db:
                now = cve_index.moment()
                cve_index.upsert(db, "cves/2026/1xxx/CVE-2026-1001.json", CVE, now)
                db.execute("INSERT INTO checkpoint VALUES(1,?,?,?,NULL)", ("a" * 40, now, now))
            inventory = {"agent": AGENT, "sources": {}, "status": "complete", "packages": [PACKAGE],
                         "vulnerabilities": [{"id": "CVE-2026-1002", "package": PACKAGE, "severity": "high"}]}
            with patch("alt.core.wazuh.snapshot", return_value=inventory):
                outcome = wazuh_correlation.scan("001", env={"ALT_CVE_INDEX": path})
        self.assertEqual([row["status"] for row in outcome["results"]], ["WAZUH_DETECTED", "ALT_DETECTED"])
        self.assertEqual(outcome["results"][1]["cve"]["sources"]["cve_project"]["status"], "available")

    def test_authenticated_api_delegates_to_scan(self):
        result = {"agent": AGENT, "status": "partial", "total": 0, "results": []}
        route = "/v1/agents/001/scan"

        def post(token=None):
            env = {"REQUEST_METHOD": "POST", "PATH_INFO": route, "CONTENT_LENGTH": "2",
                   "wsgi.input": io.BytesIO(b"{}")}
            if token:
                env["HTTP_AUTHORIZATION"] = "Bearer " + token
            statuses = []
            data = b"".join(application([TOKEN])(env, lambda status, _: statuses.append(status)))
            return statuses[0], json.loads(data)

        with patch("alt.core.wazuh_correlation.scan", return_value=result) as scan, \
             patch.dict("os.environ", {"ALT_CLI_ENABLED": "true", "ALT_CLI_ENV_FILE": ".env.example"}):
            self.assertEqual(post()[0], "401 Unauthorized")
            self.assertEqual(post(TOKEN), ("200 OK", result))
        self.assertEqual(scan.call_count, 1)
