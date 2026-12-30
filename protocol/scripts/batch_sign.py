#!/usr/bin/env python3
"""Sign leanSPHINCS messages. Foundry tests read fixtures/sign_table.json
and do not call this script.

Reads a request file, default protocol/out/sign_requests.json:
  [{"seed": "<64 hex>", "msg": "<80 hex>"}, ...]
Writes a result file, default protocol/out/sign_results.json:
  [{"pk": "0x...", "sig": "0x..."}, ...]
Foundry passes a distinct path per request so parallel tests do not share one file.

Secret state is cached under protocol/out/ so repeated forge runs do not
repeat the  key generation. Signatures are real leanSPHINCS signatures.
"""

from __future__ import annotations

import json
import pickle
import sys
from pathlib import Path

import fast_sphincs

ROOT = Path(__file__).resolve().parents[1]
REQ = ROOT / "out" / "sign_requests.json"
OUT = ROOT / "out" / "sign_results.json"
CACHE_DIR = ROOT / "out" / "sphincs_sk"


def paths() -> tuple[Path, Path]:
    req = Path(sys.argv[1]) if len(sys.argv) > 1 else REQ
    out = Path(sys.argv[2]) if len(sys.argv) > 2 else OUT
    if not req.is_absolute():
        req = ROOT / req
    if not out.is_absolute():
        out = ROOT / out
    return req, out


def load_key(seed_hex: str):
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    path = CACHE_DIR / f"{seed_hex}.pkl"
    if path.exists():
        return pickle.loads(path.read_bytes())
    pk, sk = fast_sphincs.keygen(bytes.fromhex(seed_hex), fast_sphincs.STANDARD)
    path.write_bytes(pickle.dumps((pk, sk)))
    return pk, sk


def main() -> None:
    req_path, out_path = paths()
    reqs = json.loads(req_path.read_text())
    results = []
    for req in reqs:
        seed_hex = req["seed"].lower().removeprefix("0x")
        msg = bytes.fromhex(req["msg"].lower().removeprefix("0x"))
        if len(msg) != 40:
            raise SystemExit("message must be 40 bytes")
        pk, sk = load_key(seed_hex)
        sig = fast_sphincs.sign(sk, msg)
        if sig is None or not fast_sphincs.verify(pk, msg, sig):
            raise SystemExit("sign/verify failed")
        results.append({"pk": "0x" + pk.hex(), "sig": "0x" + sig.hex()})
    out_path.write_text(json.dumps(results))
    print(json.dumps({"signed": len(results)}))


if __name__ == "__main__":
    main()
