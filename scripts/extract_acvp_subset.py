"""Extract ML-KEM-768 / ML-DSA-65 groups from downloaded NIST ACVP
internalProjection.json files into lean test fixtures.

Source: https://github.com/usnistgov/ACVP-Server tag v1.1.0.42
        gen-val/json-files/<Algorithm>/internalProjection.json
        (NIST ACVP-Server; US Government work, public domain.)
Downloaded 2026-12-25 into tests/fixtures/acvp-raw/ (not committed).
This script is the reproducible extraction step: re-download the raw
files, re-run, and diff the fixtures.
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "tests" / "fixtures" / "acvp-raw"
OUT = ROOT / "crates" / "wsup-crypto" / "tests" / "fixtures" / "acvp"
OUT.mkdir(parents=True, exist_ok=True)

KEEP = {
    "ML-KEM-keyGen-FIPS203.json": "ML-KEM-768",
    "ML-KEM-encapDecap-FIPS203.json": "ML-KEM-768",
    "ML-DSA-keyGen-FIPS204.json": "ML-DSA-65",
    "ML-DSA-sigGen-FIPS204.json": "ML-DSA-65",
    "ML-DSA-sigVer-FIPS204.json": "ML-DSA-65",
}

for filename, params in KEEP.items():
    doc = json.loads((RAW / filename).read_text(encoding="utf-8"))
    groups = [g for g in doc["testGroups"] if g.get("parameterSet") == params]
    subset = {
        "provenance": {
            "source": f"https://github.com/usnistgov/ACVP-Server/tree/v1.1.0.42/gen-val/json-files/{filename[:-5]}",
            "file": "internalProjection.json",
            "extracted": "parameterSet == ML-KEM-768 or ML-DSA-65 (see scripts/extract_acvp_subset.py)",
            "original_mode": doc.get("mode"),
            "original_algorithm": doc.get("algorithm"),
        },
        "mode": doc.get("mode"),
        "algorithm": doc.get("algorithm"),
        "testGroups": groups,
    }
    target = OUT / filename
    target.write_text(json.dumps(subset, indent=1), encoding="utf-8")
    total = sum(len(g["tests"]) for g in groups)
    print(f"{filename}: {len(groups)} groups, {total} tests -> {target} ({target.stat().st_size} bytes)")
    for g in groups:
        meta = {k: v for k, v in g.items() if k != "tests"}
        print("   ", meta, "tests:", len(g["tests"]))
