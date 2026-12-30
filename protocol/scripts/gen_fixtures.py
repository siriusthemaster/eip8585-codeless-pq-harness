#!/usr/bin/env python3
"""Generate leanSPHINCS keys and signatures used by the Foundry harness.

Keys come from fixed seeds. Signatures are real leanSPHINCS signatures over the
40-byte messages the tests need. The Foundry tests re-verify every signature
with the vendored EVM verifier before treating a claim as proven.
"""

from __future__ import annotations

import json
from pathlib import Path

from Crypto.Hash import keccak

import fast_sphincs

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "fixtures" / "leansphincs.json"

LEAN_VERIFIER = bytes.fromhex("00000000000000000000000000000000000081a3")
MAGIC = b"\x50"
DOMAIN = b"\x19\x00"


def k256(data: bytes) -> bytes:
    h = keccak.new(digest_bits=256)
    h.update(data)
    return h.digest()


def derive(verifier: bytes, key: bytes) -> bytes:
    return k256(MAGIC + verifier + key)[12:]


def ecrecover_msg40(account: bytes, digest: bytes) -> bytes:
    return k256(DOMAIN + account + digest) + bytes(8)


def main() -> None:
    seeds = [bytes([i + 1]) * 32 for i in range(4)]
    keys = []
    for i, seed in enumerate(seeds):
        pk, sk = fast_sphincs.keygen(seed, fast_sphincs.STANDARD)
        keys.append({"index": i, "seed": seed.hex(), "pk": pk.hex(), "sk": sk})

    # Account A is the codeless address of key 0. Account B reuses key 0 under
    # the same verifier only in the cross-account test's second record; here B
    # is derived from key 1 so the two addresses differ.
    acct_a = derive(LEAN_VERIFIER, bytes.fromhex(keys[0]["pk"]))
    acct_b = derive(LEAN_VERIFIER, bytes.fromhex(keys[1]["pk"]))
    permit_hash = k256(b"eip8585-permit-digest")
    other_hash = k256(b"eip8585-other-digest")

    messages = {
        "a_permit": ecrecover_msg40(acct_a, permit_hash),
        "b_permit": ecrecover_msg40(acct_b, permit_hash),
        "a_other": ecrecover_msg40(acct_a, other_hash),
        "raw_permit": permit_hash + bytes(8),
    }

    sigs = []
    for key in keys:
        for name, msg in messages.items():
            sig = fast_sphincs.sign(key["sk"], msg)
            if sig is None or not fast_sphincs.verify(bytes.fromhex(key["pk"]), msg, sig):
                raise RuntimeError(f"sign/verify failed for key {key['index']} {name}")
            sigs.append(
                {
                    "key": key["index"],
                    "name": name,
                    "msg": msg.hex(),
                    "sig": sig.hex(),
                }
            )

    # Official vector from ethereum/lean-sphincs, copied via andreolf/mldsa-gas-bench.
    official = {
        "pk": "529cbdd2840a00e2c6662c9365f797aa69ddbe4c7f877aed8f9e5be5331729f7810e6dc7bb4d4689",
        "msg": "bb0bc657e29b1da93f36178c3d9a6588904804df062e9ab44655cf14e2252d0eec4cbc7fcdb7a428",
        "sig": None,  # filled from the vector file if present
    }

    out = {
        "lean_verifier": "0x" + LEAN_VERIFIER.hex(),
        "account_a": "0x" + acct_a.hex(),
        "account_b": "0x" + acct_b.hex(),
        "permit_hash": "0x" + permit_hash.hex(),
        "other_hash": "0x" + other_hash.hex(),
        "keys": [{"index": k["index"], "seed": k["seed"], "pk": k["pk"]} for k in keys],
        "sigs": sigs,
        "official_vector_note": "Foundry also checks the published key0_0 vector from the vendored leanSPHINCS tests.",
        "official": official,
    }
    OUT.write_text(json.dumps(out, indent=2) + "\n")
    print(f"wrote {OUT}")
    print("account_a", out["account_a"])
    print("account_b", out["account_b"])


if __name__ == "__main__":
    main()
