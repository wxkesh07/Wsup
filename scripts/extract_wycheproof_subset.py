"""Extract AES-256-GCM (IV 96-bit, tag 128-bit) cases from the Wycheproof
aes_gcm_test.json downloaded from C2SP/wycheproof (main,
testvectors_v1/aes_gcm_test.json, Apache-2.0) on 2026-12-25."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
src = ROOT / "tests" / "fixtures" / "acvp-raw" / "wycheproof-aes-gcm.json"
doc = json.loads(src.read_text(encoding="utf-8"))
groups = [
    g for g in doc["testGroups"]
    if g.get("keySize") == 256 and g.get("ivSize") == 96 and g.get("tagSize") == 128
]
out = {
    "provenance": {
        "source": "https://github.com/C2SP/wycheproof/blob/main/testvectors_v1/aes_gcm_test.json",
        "extracted": "keySize=256, ivSize=96, tagSize=128 groups only (scripts/extract_wycheproof_subset.py)",
        "license": "Apache-2.0 (upstream)",
    },
    "algorithm": doc.get("algorithm"),
    "testGroups": groups,
}
target = ROOT / "crates" / "wsup-crypto" / "tests" / "fixtures" / "acvp" / "wycheproof-aes-gcm-256.json"
target.parent.mkdir(parents=True, exist_ok=True)
target.write_text(json.dumps(out, indent=1), encoding="utf-8")
print(target, target.stat().st_size, "groups:", [(g["keySize"], len(g["tests"])) for g in groups])
