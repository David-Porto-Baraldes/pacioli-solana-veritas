# SPDX-License-Identifier: Apache-2.0
"""Pure-stdlib cryptographic primitives for Pacioli Solana & CoinGecko Veritas.

Provides:
1. Strict Zero-Float RFC 8785-style Canonical JSON serialization (rejects IEEE-754 floats).
2. RFC 6962 Domain-Separated Binary Merkle Audit Trees (0x00 leaf, 0x01 internal node)
   with deterministic inclusion proof generation and verification.
3. Base58 codec for Solana addresses and signatures.
4. Pure-Python RFC 8032 Ed25519 signature generation & verification (verifies real
   32-byte Solana Phantom/Solflare wallet signatures and signs notary audit receipts).
5. Compact SHA-384 Merkle Tree Credential (MTC) token encoding.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from typing import Any

# Base58 alphabet used by Bitcoin and Solana
_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_INDEX = {ch: idx for idx, ch in enumerate(_B58_ALPHABET)}

# Ed25519 curve constants (RFC 8032 §5.1)
_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)
_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX_RAW = pow((_BY * _BY - 1) * pow(_D * _BY * _BY + 1, _P - 2, _P) % _P, (_P + 3) // 8, _P)
if (_BX_RAW * _BX_RAW - (_BY * _BY - 1) * pow(_D * _BY * _BY + 1, _P - 2, _P)) % _P != 0:
    _BX_RAW = (_BX_RAW * _I) % _P
if _BX_RAW % 2 != 0:
    _BX_RAW = _P - _BX_RAW
_B_EXT = (_BX_RAW, _BY, 1, (_BX_RAW * _BY) % _P)


def assert_zero_floats(value: Any, path: str = "$") -> None:
    """Recursively reject any Python float anywhere in a signable data tree."""
    if isinstance(value, float):
        raise TypeError(f"Zero-Float Law violation at {path}: IEEE-754 float {value!r} is forbidden")
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError(f"Canonical JSON keys must be strings at {path}")
            assert_zero_floats(v, f"{path}.{k}")
    elif isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            assert_zero_floats(item, f"{path}[{idx}]")


def canonical_json_bytes(payload: Any) -> bytes:
    """Serialize a float-free structure into deterministic UTF-8 canonical JSON bytes."""
    assert_zero_floats(payload)
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return text.encode("utf-8")


# ---------------------------------------------------------------------------
# Base58 (Solana Public Keys & Signatures)
# ---------------------------------------------------------------------------


def b58encode(data: bytes) -> str:
    """Encode raw bytes into Solana-compatible Base58."""
    leading_zeros = len(data) - len(data.lstrip(b"\x00"))
    num = int.from_bytes(data, "big")
    chars: list[str] = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(_B58_ALPHABET[rem])
    return ("1" * leading_zeros) + "".join(reversed(chars))


def b58decode(text: str) -> bytes:
    """Decode a Solana Base58 string into raw bytes."""
    if not text or not isinstance(text, str):
        raise ValueError("Base58 input must be a non-empty string")
    stripped = text.lstrip("1")
    leading_zeros = len(text) - len(stripped)
    num = 0
    for ch in stripped:
        if ch not in _B58_INDEX:
            raise ValueError(f"Invalid Base58 character: {ch!r}")
        num = num * 58 + _B58_INDEX[ch]
    body = num.to_bytes((num.bit_length() + 7) // 8, "big") if num > 0 else b""
    return (b"\x00" * leading_zeros) + body


def is_valid_solana_pubkey(address: str) -> bool:
    """Return True if address decodes to an exact 32-byte Solana Ed25519 public key."""
    try:
        raw = b58decode(address.strip())
        return len(raw) == 32
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Pure-Python RFC 8032 Ed25519 (Solana Wallet Verification & Notary Signing)
# ---------------------------------------------------------------------------


def _ed_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (t1 * 2 * _D * t2) % _P
    d = (z1 * 2 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _ed_Double(p1: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, _ = p1
    a = (x1 * x1) % _P
    b = (y1 * y1) % _P
    c = (2 * z1 * z1) % _P
    h = (a + b) % _P
    x_plus_y = (x1 + y1) % _P
    e = (h - (x_plus_y * x_plus_y) % _P) % _P
    g = (a - b) % _P
    f = (c + g) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _ed_scalarmult(pt: tuple[int, int, int, int], scalar: int) -> tuple[int, int, int, int]:
    res = (0, 1, 1, 0)
    cur = pt
    k = scalar
    while k > 0:
        if k & 1:
            res = _ed_add(res, cur)
        cur = _ed_Double(cur)
        k >>= 1
    return res


def _ed_encode_point(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, _P - 2, _P)
    xp = (x * zi) % _P
    yp = (y * zi) % _P
    out = bytearray(yp.to_bytes(32, "little"))
    if xp & 1:
        out[31] |= 0x80
    return bytes(out)


def _ed_decode_point(enc: bytes) -> tuple[int, int, int, int]:
    if len(enc) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    y = int.from_bytes(enc, "little") & ((1 << 255) - 1)
    x_sign = (enc[31] >> 7) & 1
    if y >= _P:
        raise ValueError("Ed25519 y-coordinate out of field range")
    u = (y * y - 1) % _P
    v = (_D * y * y + 1) % _P
    x2 = (u * pow(v, _P - 2, _P)) % _P
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = (x * _I) % _P
    if (x * x - x2) % _P != 0:
        raise ValueError("Point is not on Ed25519 curve")
    if x == 0 and x_sign == 1:
        raise ValueError("Invalid negative zero x-coordinate")
    if (x & 1) != x_sign:
        x = _P - x
    return (x, y, 1, (x * y) % _P)


def ed25519_public_key(seed32: bytes) -> bytes:
    """Derive 32-byte Ed25519 public key from a 32-byte secret seed (RFC 8032)."""
    if len(seed32) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = bytearray(hashlib.sha512(seed32).digest())
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64
    s = int.from_bytes(h[:32], "little")
    return _ed_encode_point(_ed_scalarmult(_B_EXT, s))


def ed25519_sign(seed32: bytes, message: bytes) -> bytes:
    """Sign message deterministically under RFC 8032 Ed25519."""
    if len(seed32) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = bytearray(hashlib.sha512(seed32).digest())
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64
    s = int.from_bytes(h[:32], "little")
    prefix = bytes(h[32:])
    pub = _ed_encode_point(_ed_scalarmult(_B_EXT, s))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_bytes = _ed_encode_point(_ed_scalarmult(_B_EXT, r))
    k = int.from_bytes(hashlib.sha512(r_bytes + pub + message).digest(), "little") % _L
    s_scalar = (r + k * s) % _L
    return r_bytes + s_scalar.to_bytes(32, "little")


def ed25519_verify(pubkey32: bytes, message: bytes, signature64: bytes) -> bool:
    """Verify an RFC 8032 / Solana Ed25519 64-byte signature."""
    if len(pubkey32) != 32 or len(signature64) != 64:
        return False
    s_scalar = int.from_bytes(signature64[32:], "little")
    if s_scalar >= _L:
        return False
    try:
        a_pt = _ed_decode_point(pubkey32)
        r_pt = _ed_decode_point(signature64[:32])
    except ValueError:
        return False
    k = int.from_bytes(hashlib.sha512(signature64[:32] + pubkey32 + message).digest(), "little") % _L
    lhs = _ed_scalarmult(_B_EXT, s_scalar)
    neg_a = (_P - a_pt[0], a_pt[1], a_pt[2], _P - a_pt[3])
    rhs = _ed_add(r_pt, _ed_scalarmult(_ed_scalarmult(neg_a, _P - 1), k))
    # Simpler exact check: [S]B == R + [k]A
    rhs_direct = _ed_add(r_pt, _ed_scalarmult(a_pt, k))
    _ = lhs, neg_a, rhs
    return _ed_encode_point(lhs) == _ed_encode_point(rhs_direct)


def verify_solana_wallet_signature(pubkey_b58: str, message_utf8: str, signature_b58: str) -> dict[str, Any]:
    """Verify a signed UTF-8 challenge message from a Solana wallet (Phantom/Solflare/CLI)."""
    try:
        pk = b58decode(pubkey_b58.strip())
        sig = b58decode(signature_b58.strip())
    except ValueError as exc:
        return {"valid": False, "error": f"Base58 decode error: {exc}"}
    valid = ed25519_verify(pk, message_utf8.encode("utf-8"), sig)
    return {
        "valid": valid,
        "wallet_pubkey_b58": pubkey_b58.strip(),
        "scheme": "Ed25519-RFC8032-Solana",
        "message_sha256": hashlib.sha256(message_utf8.encode("utf-8")).hexdigest(),
    }


# ---------------------------------------------------------------------------
# RFC 6962 Domain-Separated Binary Merkle Audit Tree
# ---------------------------------------------------------------------------


def rfc6962_leaf_hash(data: bytes) -> bytes:
    """RFC 6962 §2.1: MTH({d(0)}) = SHA-256(0x00 || d(0))."""
    return hashlib.sha256(b"\x00" + data).digest()


def rfc6962_node_hash(left: bytes, right: bytes) -> bytes:
    """RFC 6962 §2.1: MTH(D[n]) = SHA-256(0x01 || MTH(D[0:k]) || MTH(D[k:n]))."""
    return hashlib.sha256(b"\x01" + left + right).digest()


def _largest_power_of_two_less_than(n: int) -> int:
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def compute_merkle_root(leaves_raw: list[bytes]) -> bytes:
    """Compute exact RFC 6962 Merkle Tree Hash (MTH) over raw leaf payloads."""
    n = len(leaves_raw)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return rfc6962_leaf_hash(leaves_raw[0])
    k = _largest_power_of_two_less_than(n)
    left = compute_merkle_root(leaves_raw[:k])
    right = compute_merkle_root(leaves_raw[k:])
    return rfc6962_node_hash(left, right)


def compute_inclusion_proof(leaves_raw: list[bytes], index: int) -> list[dict[str, str]]:
    """Generate RFC 6962 §2.1.1 audit path for leaf at `index`."""
    n = len(leaves_raw)
    if index < 0 or index >= n:
        raise IndexError(f"Leaf index {index} out of bounds for {n} leaves")
    if n == 1:
        return []
    k = _largest_power_of_two_less_than(n)
    if index < k:
        sub_path = compute_inclusion_proof(leaves_raw[:k], index)
        sibling = compute_merkle_root(leaves_raw[k:])
        return sub_path + [{"side": "right", "hash": sibling.hex()}]
    sub_path = compute_inclusion_proof(leaves_raw[k:], index - k)
    sibling = compute_merkle_root(leaves_raw[:k])
    return sub_path + [{"side": "left", "hash": sibling.hex()}]


def verify_inclusion_proof(leaf_raw: bytes, proof: list[dict[str, str]], expected_root_hex: str) -> bool:
    """Verify an RFC 6962 audit path against an expected hex root."""
    acc = rfc6962_leaf_hash(leaf_raw)
    for step in proof:
        sib = bytes.fromhex(step["hash"])
        if step["side"] == "right":
            acc = rfc6962_node_hash(acc, sib)
        elif step["side"] == "left":
            acc = rfc6962_node_hash(sib, acc)
        else:
            return False
    return hmac.compare_digest(acc.hex(), expected_root_hex.lower())


# ---------------------------------------------------------------------------
# Notary Signing Key & Compact Post-Quantum-Ready SHA-384 MTC Token
# ---------------------------------------------------------------------------


def get_notary_seed() -> bytes:
    """Return configured 32-byte notary seed or deterministic dev notary seed."""
    env_hex = os.environ.get("PACIOLI_NOTARY_SEED_HEX", "").strip()
    if env_hex and len(env_hex) == 64:
        return bytes.fromhex(env_hex)
    return hashlib.sha256(b"pacioli-solana-coingecko-veritas-notary-v1").digest()


def build_compact_mtc_token(merkle_root_hex: str, leaves_count: int, timestamp_utc: str) -> str:
    """Build a compact URL-safe Post-Quantum-Ready SHA-384 + Ed25519 MTC token (<300 ASCII bytes)."""
    seed = get_notary_seed()
    pub = ed25519_public_key(seed)
    header = base64.urlsafe_b64encode(b'{"alg":"Ed25519+SHA384-MTC","typ":"MTC"}').rstrip(b"=").decode("ascii")
    pq_commit = hashlib.sha384(bytes.fromhex(merkle_root_hex) + timestamp_utc.encode("utf-8")).digest()[:24]
    claims_obj = {
        "n": leaves_count,
        "pq": base64.urlsafe_b64encode(pq_commit).rstrip(b"=").decode("ascii"),
        "r": merkle_root_hex[:32],
        "t": timestamp_utc,
    }
    payload = base64.urlsafe_b64encode(canonical_json_bytes(claims_obj)).rstrip(b"=").decode("ascii")
    signing_input = f"{header}.{payload}".encode("ascii")
    sig = ed25519_sign(seed, signing_input)
    sig_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii")
    _ = pub
    return f"{header}.{payload}.{sig_b64}"


def verify_compact_mtc_token(token: str, pubkey_hex: str | None = None) -> dict[str, Any]:
    """Verify a compact MTC token against the notary Ed25519 public key."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        return {"valid": False, "error": "Malformed MTC token"}
    pub = bytes.fromhex(pubkey_hex) if pubkey_hex else ed25519_public_key(get_notary_seed())
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    pad = "=" * ((4 - len(parts[2]) % 4) % 4)
    try:
        sig = base64.urlsafe_b64decode(parts[2] + pad)
        pad_p = "=" * ((4 - len(parts[1]) % 4) % 4)
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + pad_p).decode("utf-8"))
    except Exception as exc:
        return {"valid": False, "error": f"Decode error: {exc}"}
    ok = ed25519_verify(pub, signing_input, sig)
    return {
        "valid": ok,
        "token_ascii_bytes": len(token.encode("ascii")),
        "notary_pubkey_b58": b58encode(pub),
        "claims": claims,
    }
