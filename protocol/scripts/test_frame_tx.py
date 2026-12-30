#!/usr/bin/env python3
"""Local checks for the EIP-8141 type 0x06 encoder. Sends nothing."""

from __future__ import annotations

from frame_tx import (
    LEANSPHINCS_VERIFIER,
    MODE_PROOF,
    MODE_SENDER,
    MODE_VERIFY,
    encode_claim,
    encode_frame,
    encode_payload,
    encode_typed,
    public_mempool_proof_targets_ok,
    rlp_encode,
)


def main() -> None:
    assert rlp_encode(b"") == b"\x80"
    assert rlp_encode(0) == b"\x80"
    claim = encode_claim(bytes([1]) + bytes(39), bytes(40))
    assert claim[0] == 40 and claim[1] == 40
    frames = [
        encode_frame(MODE_PROOF, 0, LEANSPHINCS_VERIFIER, 23600, 0, 0, claim + bytes(6772)),
        encode_frame(MODE_VERIFY, 0x3, bytes.fromhex("11" * 20), 25000, 0, 0, b""),
        encode_frame(MODE_SENDER, 0, bytes.fromhex("11" * 20), 30000, 0, 0, b""),
    ]
    typed = encode_typed(encode_payload(702633016, 0, bytes.fromhex("11" * 20), frames, 10**15, 1))
    assert typed[0] == 0x06
    assert public_mempool_proof_targets_ok(frames)
    bad = [encode_frame(MODE_PROOF, 0, bytes.fromhex("22" * 20), 50000, 0, 0, claim)]
    assert not public_mempool_proof_targets_ok(bad)
    print("frame encoder ok", len(typed))


if __name__ == "__main__":
    main()
