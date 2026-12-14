"""Create a small, explicitly synthetic offline demonstration database."""

import argparse
import json
from pathlib import Path

from vuln_aggregator.connectors.base import FetchedRecord
from vuln_aggregator.db import Database
from vuln_aggregator.schema import envelope_from_payload
from vuln_aggregator.service import ingest_record, show_identifier


IDENTIFIER = "CVE-2099-12345"


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate synthetic offline demo data")
    parser.add_argument("--db", default="data/demo.db")
    parser.add_argument("--raw-dir", default="data/demo-raw")
    args = parser.parse_args()
    database = Database(Path(args.db), Path(args.raw_dir))
    database.initialize()

    records = [
        ("nvd", {"id": IDENTIFIER, "descriptions": [{"lang": "en", "value": "Synthetic example"}],
                 "cvss": {"version": "3.1", "baseScore": 9.8}}),
        ("github", {"ghsa_id": "GHSA-aaaa-bbbb-cccc", "cve_id": IDENTIFIER,
                    "summary": "Synthetic advisory", "cvss": {"version": "3.1", "score": 9.1}}),
        ("osv", {"id": "OSV-2099-demo", "aliases": [IDENTIFIER], "summary": "Synthetic OSV revision 1",
                 "affected": [{"package": {"ecosystem": "PyPI", "name": "demo-package"}}]}),
        ("cisa", {"cveID": IDENTIFIER, "requiredAction": "Synthetic action; not an actual KEV entry"}),
    ]
    for source, payload in records:
        if source == "osv" and database.record_by_key("osv", "OSV-2099-demo"):
            continue
        raw = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
        ingest_record(database, FetchedRecord(envelope_from_payload(source, payload), raw))

    if len(database.revisions("osv", "OSV-2099-demo")) == 1:
        updated = dict(records[2][1], summary="Synthetic OSV revision 2")
        raw = json.dumps(updated, ensure_ascii=False, sort_keys=True).encode("utf-8")
        ingest_record(database, FetchedRecord(envelope_from_payload("osv", updated), raw))

    other = {"id": "OSV-2099-unrelated", "summary": "Same package, different vulnerability",
             "affected": [{"package": {"ecosystem": "PyPI", "name": "demo-package"}}]}
    raw = json.dumps(other, ensure_ascii=False, sort_keys=True).encode("utf-8")
    soft = ingest_record(database, FetchedRecord(envelope_from_payload("osv", other), raw))
    views = show_identifier(database, IDENTIFIER)
    assert len(views) == 1 and len(views[0]["sources"]) == 4
    assert soft["vulnerability_id"] != views[0]["vulnerability_id"]
    print(json.dumps({"synthetic": True, "database": str(Path(args.db).resolve()),
                      "identifier": IDENTIFIER, "sources": [item["source"] for item in views[0]["sources"]],
                      "osv_revisions": len(database.revisions("osv", "OSV-2099-demo")),
                      "soft_candidates": len(soft["soft_candidates"])}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
