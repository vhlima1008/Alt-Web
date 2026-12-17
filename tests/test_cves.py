from datetime import UTC, datetime
import io
import json
import tarfile
import unittest
from unittest.mock import patch

from alt import cves
from alt.core import InputError


class CveTests(unittest.TestCase):
    def test_utc_filters(self):
        now = datetime(2026, 12, 16, 15, tzinfo=UTC)
        self.assertEqual(cves.make_query({"since": "24h"}, now).start,
                         datetime(2026, 12, 15, 15, tzinfo=UTC))
        self.assertEqual(cves.make_query({"to": "2026-12-16"}, now).end,
                         datetime(2026, 12, 17, tzinfo=UTC))
        for options in ({"from": "2026-02-30"}, {"since": "2d", "to": "2026-12-16"}):
            with self.assertRaises(InputError):
                cves.make_query(options, now)

    def test_archive_sort_matching_and_limit(self):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            for number, assigner in [(1001, "microsoft"), (1002, "other"), (1003, "microsoft")]:
                identifier = f"CVE-2026-{number}"
                payload = json.dumps({
                    "dataVersion": "5.1.1",
                    "cveMetadata": {"cveId": identifier, "state": "PUBLISHED", "assignerShortName": assigner,
                                    "datePublished": f"2026-12-0{number - 1000}T00:00:00Z"},
                    "containers": {"cna": {"affected": [{"product": "Example Product"}]}},
                }).encode()
                info = tarfile.TarInfo(f"ref/cves/2026/1xxx/{identifier}.json")
                info.size = len(payload)
                archive.addfile(info, io.BytesIO(payload))

        def open_fixture(url, **_kwargs):
            tag = "cve_2026-12-16_1500Z"
            if url.endswith("/latest"):
                return io.BytesIO(json.dumps({"tag_name": tag}).encode())
            self.assertTrue(url.endswith(f"/refs/tags/{tag}"))
            return io.BytesIO(buffer.getvalue())

        with patch("alt.cves.urlopen", side_effect=open_fixture):
            result = cves.search(cves.Query(release="latest", schema="5.1.1", assigner="microsoft",
                                            search="example product", limit=1))
        self.assertEqual(result["total"], 2)
        self.assertEqual([row["id"] for row in result["results"]], ["CVE-2026-1003"])
