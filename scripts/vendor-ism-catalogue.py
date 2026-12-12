#!/usr/bin/env python3
"""Regenerate crates/phylax-posture/data/ism-controls.json from ASD's OSCAL catalogue.

Usage: scripts/vendor-ism-catalogue.py [PATH/TO/NEW/ISM_catalog.json]

The upstream catalogue is committed unmodified as data/upstream/ISM_catalog.json, with its
SHA-256 pinned next to it, so anyone can check it against ASD's file
(https://github.com/AustralianCyberSecurityCentre/ism-oscal mirrors
https://www.cyber.gov.au/ism/oscal). Without an argument the script reads that file. With a
path (a new quarterly release) it first copies the new file over it. It then writes the slim
extract Phylax embeds (control id, revision, statement text) to ism-controls.json and pins
both files' SHA-256. Tests check both pins and that the extract matches the upstream file.
After an ISM release: run the script with the new file, review the diff and commit.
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


def main(path=None):
    upstream = DATA / "upstream/ISM_catalog.json"
    if path:
        upstream.write_bytes(Path(path).read_bytes())
    raw = upstream.read_bytes()
    (DATA / "upstream/ISM_catalog.json.sha256").write_text(hashlib.sha256(raw).hexdigest() + "\n")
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
    if len(sys.argv) > 2:
        sys.exit(__doc__)
    main(sys.argv[1] if len(sys.argv) == 2 else None)
