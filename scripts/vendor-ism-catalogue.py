#!/usr/bin/env python3
"""Regenerate crates/phylax-posture/data/ism-controls.json from ASD's OSCAL catalogue.

Usage: scripts/vendor-ism-catalogue.py PATH/TO/ISM_catalog.json

Get the catalogue from https://github.com/AustralianCyberSecurityCentre/ism-oscal (a mirror
of https://www.cyber.gov.au/ism/oscal). The script keeps only what Phylax uses (control id,
revision, statement text) and records the upstream version and SHA-256, then writes the
SHA-256 of its own output to ism-controls.json.sha256, which a test checks. Run it again
when ASD publishes a new quarterly ISM, review the diff, and commit both files.
"""
import hashlib
import json
import sys
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "crates/phylax-posture/data"


def controls(node):
    for group in node.get("groups", []):
        yield from controls(group)
    for control in node.get("controls", []):
        yield control
        yield from controls(control)


def prop(control, name):
    return next((p["value"] for p in control.get("props", []) if p["name"] == name), None)


def main(path):
    raw = Path(path).read_bytes()
    catalog = json.loads(raw)["catalog"]
    out = []
    for c in controls(catalog):
        if c.get("class") != "ISM-control":
            continue
        statement = next((p["prose"] for p in c.get("parts", []) if p.get("name") == "statement"), "")
        out.append({"id": c["id"].upper(), "revision": prop(c, "revision"), "statement": statement})
    out.sort(key=lambda c: c["id"])
    doc = {
        "source": "ASD ISM OSCAL catalogue (ISM_catalog.json), CC BY 4.0, (c) Commonwealth of Australia",
        "catalogue_version": catalog["metadata"]["version"],
        "catalogue_last_modified": catalog["metadata"]["last-modified"],
        "catalogue_sha256": hashlib.sha256(raw).hexdigest(),
        "controls": out,
    }
    body = (json.dumps(doc, indent=1, ensure_ascii=False) + "\n").encode()
    (DATA / "ism-controls.json").write_bytes(body)
    (DATA / "ism-controls.json.sha256").write_text(hashlib.sha256(body).hexdigest() + "\n")
    print(f"{len(out)} controls, catalogue {doc['catalogue_version']}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
