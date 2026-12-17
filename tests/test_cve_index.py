from contextlib import redirect_stdout
from copy import deepcopy
from datetime import UTC, datetime, timedelta
import io
import json
import os
from pathlib import Path
import tempfile
from threading import Thread
from unittest import TestCase
from unittest.mock import patch
from wsgiref.simple_server import WSGIRequestHandler, make_server

from alt.core import InputError, cve_index, cves
from alt.core.cve_sources import SourceFailure
from alt.server import application

FIRST = "a" * 40
SECOND = "b" * 40
FETCHED = "2026-12-16T12:00:00Z"
KEY = "test-token-" * 4


def item(number, score=4.0):
    cve_id = f"CVE-2026-{number}"
    date = (datetime(2026, 12, 1, tzinfo=UTC) + timedelta(days=number - 1000)).isoformat()
    record = {
        "dataVersion": "5.1.1",
        "cveMetadata": {"cveId": cve_id, "state": "PUBLISHED", "datePublished": date,
                        "assignerShortName": "example"},
        "containers": {"cna": {"title": "Example Product",
                               "metrics": [{"cvssV3_1": {"version": "3.1", "baseScore": score}}]}},
    }
    return f"cves/2026/1xxx/{cve_id}.json", record


def batch(date, updated=()):
    return date, {"new": [], "updated": [{"cveId": identifier} for identifier in updated], "error": []}


class Quiet(WSGIRequestHandler):
    def log_message(self, *_args):
        pass


class IndexTests(TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = str(Path(directory.name) / "index.sqlite")
        clock = patch("alt.core.cve_index.moment", return_value=datetime.fromisoformat(FETCHED).timestamp())
        clock.start()
        self.addCleanup(clock.stop)
        self.rows = [item(number, 9.8 if number == 1000 else 4.0) for number in range(1000, 1026)]

    def bootstrap(self):
        with patch("alt.core.cve_index.official_snapshot", return_value=(FIRST, [batch(100)])), \
             patch("alt.core.cves.records", return_value=iter(self.rows)):
            return cve_index.sync(self.path)

    def test_prioritization_is_global_and_paging_is_stable(self):
        self.assertEqual(self.bootstrap()["records"], 26)
        self.assertEqual(Path(self.path).stat().st_mode & 0o777, 0o600)
        query = cves.make_query({"min_cvss": 9, "sort": "cvss", "limit": 1,
                                 "from": "2026-12-01", "to": "2026-12-26"})
        result = cves.search(query, index_path=self.path)
        self.assertEqual(result["total"], 26)
        self.assertEqual(result["filtered_total"], 1)
        self.assertEqual(result["results"][0]["id"], "CVE-2026-1000")
        self.assertEqual(result["index"]["sources"]["nvd"]["unknown"], 26)
        self.assertEqual(result["index"]["status"], "partial")
        next_page = cves.make_query({"sort": "cvss", "limit": 1, "offset": 1})
        self.assertEqual(cves.search(next_page, index_path=self.path)["results"][0]["id"], "CVE-2026-1001")
        self.assertEqual(cves.search(cves.make_query({"kev": False}), index_path=self.path)["filtered_total"], 0)

    def test_incremental_checkpoint_withdrawal_and_rollback(self):
        self.bootstrap()
        withdrawn = deepcopy(self.rows[0])
        withdrawn[1]["cveMetadata"]["state"] = "REJECTED"
        with patch("alt.core.cve_index.official_snapshot",
                   return_value=(SECOND, [batch(100), batch(110, ["CVE-2026-1000"])])), \
             patch("alt.core.cves.records", return_value=iter([withdrawn])) as download:
            self.assertEqual(cve_index.sync(self.path)["changed"], 1)
            download.assert_called_once_with(SECOND, "CVE-2026-1000")
            self.assertEqual(cve_index.sync(self.path)["changed"], 0)
        query = cves.make_query({"id": "CVE-2026-1000"})
        self.assertEqual(cves.search(query, index_path=self.path)["total"], 0)

        def interrupted(*_args):
            yield item(1000, 10)
            raise OSError("interrupted")

        with patch("alt.core.cve_index.official_snapshot",
                   return_value=("c" * 40, [batch(110), batch(120, ["CVE-2026-1000"])])), \
             patch("alt.core.cves.records", side_effect=interrupted):
            with self.assertRaises(cves.SourceError):
                cve_index.sync(self.path)
        retained = cves.search(query, index_path=self.path)
        self.assertEqual(retained["ref"], SECOND)
        self.assertEqual(retained["total"], 0)
        self.assertTrue(retained["index"]["catalog_stale"])
        with patch("alt.core.cve_index.official_snapshot", return_value=("c" * 40, [batch(120)])):
            with self.assertRaisesRegex(InputError, "--rebuild"):
                cve_index.sync(self.path)

    def test_failed_refresh_preserves_evidence_and_disables_negative_filter(self):
        self.bootstrap()
        identifier = "CVE-2026-1000"
        time = datetime.fromisoformat(FETCHED).timestamp()
        target = datetime(2026, 12, 1, tzinfo=UTC)
        keyword = dict(start=target, end=target + timedelta(days=1))
        with patch("alt.core.cve_index.moment", return_value=time), \
             patch("alt.core.cve_sources.nvd_lookup", return_value=(None, FETCHED)), \
             patch("alt.core.cve_sources.epss_batch", return_value=({identifier: {"epss": "0.8", "percentile": "0.95"}}, FETCHED)), \
             patch("alt.core.cve_sources.kev_catalog", return_value=((FETCHED, {}), FETCHED)):
            refreshed = cve_index.refresh(self.path, limit=1, **keyword)
        self.assertTrue(all(source["saved"] == 1 for source in refreshed.values()))
        query = cves.make_query({"id": identifier, "enrich": True})
        with patch("alt.core.cve_index.moment", return_value=time + 1):
            result = cves.search(query, index_path=self.path)
            self.assertEqual(result["index"]["status"], "complete")
        later = time + 86401
        unavailable = SourceFailure("unavailable", "offline")
        with patch("alt.core.cve_index.moment", return_value=later), \
             patch("alt.core.cve_sources.nvd_lookup", side_effect=unavailable), \
             patch("alt.core.cve_sources.epss_batch", side_effect=unavailable), \
             patch("alt.core.cve_sources.kev_catalog", side_effect=unavailable):
            refreshed = cve_index.refresh(self.path, limit=1, **keyword)
            self.assertTrue(all(source["failed"] == 1 for source in refreshed.values()))
            evidence = cves.search(query, index_path=self.path)["results"][0]["enrichment"]
            self.assertEqual(evidence["epss"]["probability"], 0.8)
            self.assertFalse(evidence["kev"]["listed"])
            self.assertTrue(evidence["sources"]["first_epss"]["stale"])
            self.assertEqual(evidence["sources"]["first_epss"]["last_attempt_error"], "unavailable")
            filtered = cves.search(cves.make_query({"id": identifier, "kev": False}), index_path=self.path)
            self.assertEqual(filtered["filtered_total"], 0)

    def test_wal_reader_keeps_previous_snapshot_during_sync(self):
        self.bootstrap()
        changed = item(1000, 10)
        query = cves.make_query({"id": "CVE-2026-1000", "sort": "cvss"})

        def updating(*_args):
            yield changed
            old = cves.search(query, index_path=self.path)
            self.assertEqual(old["ref"], FIRST)
            self.assertEqual(old["results"][0]["enrichment"]["selected_cvss"]["score"], 9.8)

        with patch("alt.core.cve_index.official_snapshot",
                   return_value=(SECOND, [batch(100), batch(110, ["CVE-2026-1000"])])), \
             patch("alt.core.cves.records", side_effect=updating):
            cve_index.sync(self.path)
        new = cves.search(query, index_path=self.path)
        self.assertEqual(new["ref"], SECOND)
        self.assertEqual(new["results"][0]["enrichment"]["selected_cvss"]["score"], 10)
