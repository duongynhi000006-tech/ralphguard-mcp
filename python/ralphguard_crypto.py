#!/usr/bin/env python3
"""Pure Python 3 stdlib Alephium Crypto & BlockFlow 4x4 Shard-Group Mirror.

Exact cross-engine mirror of lib/ralphguard_crypto.mjs:
- RFC 7693 BLAKE2b-256 (hashlib.blake2b digest_size=32)
- FIPS 180-4 SHA-256 + Domain-Separated 0x00/0x01 Merkle Root
- Canonical Base58 Codec (P2PKH / P2MPKH / P2SH / P2C / Groupless)
- Alephium BlockFlow 4x4 (16-chain) djb2 + xorByte shard-group derivation
"""

from __future__ import annotations

import hashlib
from typing import Any, Dict, Sequence

ALEPHIUM_GROUPS = 4
ALEPHIUM_CHAINS = 16
MIN_CONTRACT_DEPOSIT_ATTO = 100000000000000000
MIN_UTXO_DUST_ATTO = 1000000000000000
MIN_GAS_AMOUNT = 20000
MIN_GAS_PRICE_ATTO = 100000000000

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B58_MAP = {ch: idx for idx, ch in enumerate(B58_ALPHABET)}


def blake2b256_bytes(data: bytes | str) -> bytes:
    raw = data if isinstance(data, (bytes, bytearray)) else str(data).encode("utf-8")
    return hashlib.blake2b(raw, digest_size=32).digest()


def blake2b256_hex(data: bytes | str) -> str:
    return blake2b256_bytes(data).hex()


def sha256_bytes(data: bytes | str) -> bytes:
    raw = data if isinstance(data, (bytes, bytearray)) else str(data).encode("utf-8")
    return hashlib.sha256(raw).digest()


def sha256_hex(data: bytes | str) -> str:
    return sha256_bytes(data).hex()


def domain_leaf_hash(payload: bytes | str) -> bytes:
    raw = payload if isinstance(payload, (bytes, bytearray)) else str(payload).encode("utf-8")
    return hashlib.sha256(b"\x00" + bytes(raw)).digest()


def domain_node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def compute_bundle_merkle_root(leaves: Sequence[str]) -> str:
    if not leaves:
        return domain_leaf_hash("EMPTY_BUNDLE").hex()
    sorted_leaves = sorted(str(x) for x in leaves)
    level = [domain_leaf_hash(s) for s in sorted_leaves]
    while len(level) > 1:
        nxt = []
        for idx in range(0, len(level), 2):
            left = level[idx]
            right = level[idx + 1] if idx + 1 < len(level) else level[idx]
            nxt.append(domain_node_hash(left, right))
        level = nxt
    return level[0].hex()


def base58_encode(raw: bytes) -> str:
    if not raw:
        return ""
    zeros = 0
    while zeros < len(raw) and raw[zeros] == 0:
        zeros += 1
    num = int.from_bytes(raw[zeros:], "big")
    chars = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(B58_ALPHABET[rem])
    chars.extend(["1"] * zeros)
    return "".join(reversed(chars))


def base58_decode(text: str) -> bytes:
    s = str(text).strip()
    if not s:
        raise ValueError("Empty Base58 string")
    zeros = 0
    while zeros < len(s) and s[zeros] == "1":
        zeros += 1
    num = 0
    for idx in range(zeros, len(s)):
        ch = s[idx]
        if ch not in B58_MAP:
            raise ValueError(f"Invalid Base58 character '{ch}' at index {idx}")
        num = num * 58 + B58_MAP[ch]
    body = num.to_bytes((num.bit_length() + 7) // 8, "big") if num > 0 else b""
    return (b"\x00" * zeros) + body


def _to_signed_int32(val: int) -> int:
    v = val & 0xFFFFFFFF
    return v - 0x100000000 if v >= 0x80000000 else v


def djb2_hash(raw: bytes) -> int:
    h = 5381
    for b in raw:
        sb = b - 256 if b > 127 else b
        h = _to_signed_int32(((h << 5) + h) + sb)
    return _to_signed_int32(h | 1)


def xor_byte(int_val: int) -> int:
    u = int_val & 0xFFFFFFFF
    return ((u >> 24) ^ (u >> 16) ^ (u >> 8) ^ u) & 0xFF


def blockflow_chain_index(from_group: int, to_group: int) -> int:
    if not (0 <= from_group < ALEPHIUM_GROUPS and 0 <= to_group < ALEPHIUM_GROUPS):
        raise ValueError(f"Invalid BlockFlow group pair ({from_group}, {to_group})")
    return from_group * ALEPHIUM_GROUPS + to_group


def encode_alephium_address(address_type: str, hash32: bytes) -> str:
    if len(hash32) != 32:
        raise ValueError("Expected 32-byte payload")
    tag_map = {"P2PKH": 0x00, "P2SH": 0x02, "P2C": 0x03, "GROUPLESS": 0x04}
    tag = tag_map.get(address_type.upper())
    if tag is None:
        raise ValueError(f"Unsupported address_type: {address_type}")
    return base58_encode(bytes([tag]) + hash32)


def inspect_alephium_address(address: str) -> Dict[str, Any]:
    raw_str = str(address or "").strip()
    parts = raw_str.split(":")
    if len(parts) > 2:
        return {"valid": False, "error": "Malformed group suffix", "address": raw_str}
    base_addr = parts[0]
    explicit_group = int(parts[1]) if len(parts) == 2 and parts[1].isdigit() else None
    try:
        decoded = base58_decode(base_addr)
    except ValueError as exc:
        return {"valid": False, "error": str(exc), "address": raw_str}
    if len(decoded) < 33:
        return {"valid": False, "error": f"Decoded address too short ({len(decoded)} bytes)", "address": raw_str}
    tag = decoded[0]
    payload = decoded[1:]
    if tag in (0x00, 0x02):
        if len(payload) != 32:
            return {"valid": False, "error": "P2PKH/P2SH payload must be 32 bytes", "address": raw_str}
        djb = djb2_hash(payload)
        xb = xor_byte(djb)
        grp = xb % ALEPHIUM_GROUPS
        return {
            "valid": True,
            "address": raw_str,
            "type": "P2PKH" if tag == 0x00 else "P2SH",
            "type_tag": tag,
            "is_contract": False,
            "groupless": False,
            "group": grp,
            "djb2_int32": djb,
            "xor_byte": xb,
            "intra_group_chain_index": blockflow_chain_index(grp, grp),
            "payload_hex": payload.hex(),
        }
    if tag == 0x03:
        if len(payload) != 32:
            return {"valid": False, "error": "P2C contract payload must be 32 bytes", "address": raw_str}
        grp = payload[31] % ALEPHIUM_GROUPS
        return {
            "valid": True,
            "address": raw_str,
            "type": "P2C",
            "type_tag": tag,
            "is_contract": True,
            "groupless": False,
            "group": grp,
            "last_byte": payload[31],
            "intra_group_chain_index": blockflow_chain_index(grp, grp),
            "payload_hex": payload.hex(),
        }
    if tag == 0x04:
        return {
            "valid": True,
            "address": raw_str,
            "type": "GROUPLESS",
            "type_tag": tag,
            "is_contract": False,
            "groupless": True,
            "group": explicit_group,
            "payload_hex": payload.hex(),
        }
    if tag == 0x01 and len(payload) >= 33:
        first_hash = payload[1:33]
        grp = xor_byte(djb2_hash(first_hash)) % ALEPHIUM_GROUPS
        return {
            "valid": True,
            "address": raw_str,
            "type": "P2MPKH",
            "type_tag": tag,
            "is_contract": False,
            "groupless": False,
            "group": grp,
            "intra_group_chain_index": blockflow_chain_index(grp, grp),
            "payload_hex": payload.hex(),
        }
    return {"valid": False, "error": f"Unknown address type tag 0x{tag:x}", "address": raw_str}
