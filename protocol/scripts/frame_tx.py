#!/usr/bin/env python3
"""Current EIP-8141 type 0x06 payload encoder.

Payload:
  [chain_id, nonce_keys, nonce, sender, frames, fees, blob_versioned_hashes]
  frames = [[mode, flags, target, [execution, state], value, data], ...]
  fees = [max_fee, max_priority_fee_per_gas]

This is the encoding in EIP-8141 master as read on 2026-12-30. The earlier
hegota-8141-stealth-paymaster encoder carried a payer field and a different
frame shape. That older shape is not used here.

The encoder never sends a transaction.
"""

from __future__ import annotations

FRAME_TX_TYPE = 0x06
MODE_VERIFY = 1
MODE_SENDER = 2
MODE_PROOF = 3
LEANSPHINCS_VERIFIER = bytes.fromhex("00000000000000000000000000000000000081a3")
SECP256K1_VERIFIER = bytes.fromhex("00000000000000000000000000000000000081a1")


def _int_bytes(value: int) -> bytes:
    if value < 0:
        raise ValueError("negative")
    if value == 0:
        return b""
    length = (value.bit_length() + 7) // 8
    return value.to_bytes(length, "big")


def rlp_encode(item) -> bytes:
    if isinstance(item, int):
        return rlp_encode(_int_bytes(item))
    if isinstance(item, (bytes, bytearray)):
        data = bytes(item)
        if len(data) == 1 and data[0] < 0x80:
            return data
        return _len_prefix(data, 0x80)
    if isinstance(item, list):
        payload = b"".join(rlp_encode(x) for x in item)
        return _len_prefix(payload, 0xC0)
    raise TypeError(type(item))


def _len_prefix(data: bytes, offset: int) -> bytes:
    if len(data) < 56:
        return bytes([offset + len(data)]) + data
    len_bytes = _int_bytes(len(data))
    return bytes([offset + 55 + len(len_bytes)]) + len_bytes + data


def encode_claim(key: bytes, msg: bytes) -> bytes:
    if not (32 <= len(key) <= 64 and 32 <= len(msg) <= 64):
        raise ValueError("claim lengths")
    if not any(key):
        raise ValueError("zero key")
    return bytes([len(key), len(msg)]) + key + msg


def encode_frame(mode: int, flags: int, target: bytes, execution: int, state: int, value: int, data: bytes) -> list:
    if len(target) != 20:
        raise ValueError("target")
    return [mode, flags, target, [execution, state], value, data]


def encode_payload(
    chain_id: int,
    nonce: int,
    sender: bytes,
    frames: list,
    max_fee: int,
    max_priority_fee: int,
    nonce_keys: list | None = None,
    blob_versioned_hashes: list | None = None,
) -> bytes:
    if len(sender) != 20:
        raise ValueError("sender")
    payload = [
        chain_id,
        nonce_keys or [],
        nonce,
        sender,
        frames,
        [max_fee, max_priority_fee],
        blob_versioned_hashes or [],
    ]
    return rlp_encode(payload)


def encode_typed(payload: bytes) -> bytes:
    return bytes([FRAME_TX_TYPE]) + payload


def public_mempool_proof_targets_ok(frames: list) -> bool:
    """EIP-8141 structural rule 1: PROOF frames target a protocol verifier."""
    allowed = {SECP256K1_VERIFIER, LEANSPHINCS_VERIFIER}
    for frame in frames:
        if frame[0] == MODE_PROOF and frame[2] not in allowed:
            return False
    return True
