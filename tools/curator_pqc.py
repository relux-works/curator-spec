#!/usr/bin/env python3
"""Curator v2 Pure-Python PQC Verification Engine (SPEC-01, DEC-28 self-contained PQC v4 parity).

Implements deterministic, zero-dependency stdlib verification for all 7 Core MTI
post-quantum / hybrid signature algorithms over 64-byte signing_digest_512 =
H_tag512(record_type, JCS(body)) (or SHA512(M_git) for Core-native Git SSHSIG):
  - NIST FIPS 204: ml-dsa-44, ml-dsa-65, ml-dsa-87 (ML-DSA.Verify with ctx over 64B signing_digest_512)
  - NIST FIPS 205: slh-dsa-sha2-128s, slh-dsa-sha2-192s (SLH-DSA.Verify with ctx over 64B signing_digest_512)
  - Hybrid hardware+PQ: p256+ml-dsa-65 (low-S P-256 over SHA256(ctx||signing_digest_512) AND ML-DSA-65 over signing_digest_512)
  - Hybrid OpenSSH 10.6: ssh-mldsa44-ed25519 (SSHSIG + COMPSIG-MLDSA44-Ed25519-SHA512 over SHA512(signing_digest_512) or SHA512(M_git))
Plus transitional classical read-only verification (legacy-ecc-v1) over 32-byte digest_32B:
  - p256 (SEC 1 compressed 33B, strict low-S raw r||s 64B over digest_32B)
  - p384 (SEC 1 compressed 49B, strict low-S raw r||s 96B over SHA-384(digest_32B))
  - rsa-pss-3072 (384B BE modulus, e=65537, RSASSA-PSS SHA-384 + MGF1-SHA-384 + 48B salt over digest_32B)
  - ed25519 / ssh-ed25519 (RFC 8032 strict cofactorless, non-small-order rejection)
Plus strict unpadded RFC 4648 §5 base64url canonical decoding (zero trailing bits).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import struct
from typing import Any

# ---------------------------------------------------------------------------
# Strict unpadded RFC 4648 §5 base64url (SPEC-01 §3.5.1, SL-WIRE-012)
# ---------------------------------------------------------------------------

B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+\Z")
HEX_LOWER_RE = re.compile(r"^[0-9a-f]+\Z")
VALID_DOMAIN_PREFIXES = frozenset({"seallink-v1", "curator-v2"})
VALID_GIT_SSHSIG_ALGS = frozenset({"ssh-mldsa44-ed25519", "ssh-ed25519"})
PQ_SIGNATURE_ALGS = frozenset(
    {
        "ml-dsa-44",
        "ml-dsa-65",
        "ml-dsa-87",
        "slh-dsa-sha2-128s",
        "slh-dsa-sha2-192s",
        "p256+ml-dsa-65",
        "ssh-mldsa44-ed25519",
    }
)
CLASSICAL_SIGNATURE_ALGS = frozenset({"p256", "ed25519", "ssh-ed25519", "p384", "rsa-pss-3072"})
VALID_ENCODINGS = frozenset({"base64url", "hex"})
SSHSIG_ARMOR_BEGIN = "-----BEGIN SSH SIGNATURE-----"
SSHSIG_ARMOR_END = "-----END SSH SIGNATURE-----"


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode_strict(s: str, expected_raw_len: int | None = None) -> bytes | None:
    """Decode strict unpadded RFC 4648 §5 base64url enforcing zero canonical trailing bits."""
    if not isinstance(s, str) or not s or not B64URL_RE.match(s):
        return None
    if len(s) % 4 == 1:
        return None
    pad = "=" * ((4 - (len(s) % 4)) % 4)
    try:
        raw = base64.urlsafe_b64decode(s + pad)
    except Exception:
        return None
    if b64url_encode(raw) != s:
        return None
    if expected_raw_len is not None and len(raw) != expected_raw_len:
        return None
    return raw


def hex_decode_strict(s: str, expected_raw_len: int | None = None) -> bytes | None:
    if not isinstance(s, str) or not s or len(s) % 2 != 0 or not HEX_LOWER_RE.match(s):
        return None
    raw = bytes.fromhex(s)
    if expected_raw_len is not None and len(raw) != expected_raw_len:
        return None
    return raw


def h_tag(tag: str, payload: bytes) -> bytes:
    """Tagged SHA-256 hash (32 bytes): SHA256(SHA256(tag) || SHA256(tag) || payload)."""
    th = hashlib.sha256(tag.encode("utf-8")).digest()
    return hashlib.sha256(th + th + payload).digest()


def h_tag512(tag: str, payload: bytes) -> bytes:
    """Tagged SHA-512 hash (64 bytes, DEC-28 signing_digest_512): SHA512(SHA512(tag) || SHA512(tag) || payload)."""
    th = hashlib.sha512(tag.encode("utf-8")).digest()
    return hashlib.sha512(th + th + payload).digest()


# ---------------------------------------------------------------------------
# NIST P-256 (secp256r1) — SEC 1 compressed point + strict low-S ECDSA Verify
# ---------------------------------------------------------------------------

P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_A = P256_P - 3
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5


def _p256_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P256_P == 0:
            return None
        lam = ((3 * x1 * x1 + P256_A) * pow((2 * y1) % P256_P, P256_P - 2, P256_P)) % P256_P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % P256_P, P256_P - 2, P256_P)) % P256_P
    x3 = (lam * lam - x1 - x2) % P256_P
    y3 = (lam * (x1 - x3) - y1) % P256_P
    return (x3, y3)


def _p256_mul(k: int, pt: tuple[int, int]) -> tuple[int, int] | None:
    res = None
    cur: tuple[int, int] | None = pt
    k %= P256_N
    while k > 0:
        if k & 1:
            res = _p256_add(res, cur)
        cur = _p256_add(cur, cur)
        k >>= 1
    return res


def p256_decompress(pk: bytes) -> tuple[int, int] | None:
    if len(pk) != 33 or pk[0] not in (0x02, 0x03):
        return None
    x = int.from_bytes(pk[1:], "big")
    if x >= P256_P:
        return None
    rhs = (pow(x, 3, P256_P) + P256_A * x + P256_B) % P256_P
    # P256_P % 4 == 3 -> sqrt(rhs) = rhs^((P+1)//4) mod P
    y = pow(rhs, (P256_P + 1) // 4, P256_P)
    if (y * y) % P256_P != rhs:
        return None
    if (y & 1) != (pk[0] & 1):
        y = P256_P - y
    return (x, y)


def p256_compress(pt: tuple[int, int]) -> bytes:
    x, y = pt
    return bytes([0x02 | (y & 1)]) + x.to_bytes(32, "big")


def p256_pubkey_from_priv(d: int) -> bytes:
    if not (1 <= d < P256_N):
        raise ValueError("invalid P-256 private scalar")
    pt = _p256_mul(d, (P256_GX, P256_GY))
    if pt is None:
        raise ValueError("point at infinity")
    return p256_compress(pt)


def _rfc6979_p256_k(d: int, digest_32b: bytes) -> int:
    """RFC 6979 §3.2 deterministic ECDSA nonce generation for P-256 / SHA-256."""
    x_oct = d.to_bytes(32, "big")
    z = int.from_bytes(digest_32b, "big") % P256_N
    h1_oct = z.to_bytes(32, "big")
    v = b"\x01" * 32
    k_mac = b"\x00" * 32
    k_mac = hmac.new(k_mac, v + b"\x00" + x_oct + h1_oct, hashlib.sha256).digest()
    v = hmac.new(k_mac, v, hashlib.sha256).digest()
    k_mac = hmac.new(k_mac, v + b"\x01" + x_oct + h1_oct, hashlib.sha256).digest()
    v = hmac.new(k_mac, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k_mac, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < P256_N:
            return cand
        k_mac = hmac.new(k_mac, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k_mac, v, hashlib.sha256).digest()


def p256_sign_prehash(d: int, digest_32b: bytes, k: int | None = None) -> bytes:
    """Sign a 32-byte digest with P-256, returning canonical low-S 64B raw r||s."""
    if not (1 <= d < P256_N) or len(digest_32b) != 32:
        raise ValueError("invalid P-256 signing input")
    z = int.from_bytes(digest_32b, "big")
    nonce = _rfc6979_p256_k(d, digest_32b) if k is None else k
    if not (1 <= nonce < P256_N):
        raise ValueError("invalid P-256 nonce")
    pt = _p256_mul(nonce, (P256_GX, P256_GY))
    if pt is None:
        raise ValueError("nonce produced infinity")
    r = pt[0] % P256_N
    if r == 0:
        raise ValueError("nonce produced r == 0")
    s = (pow(nonce, P256_N - 2, P256_N) * (z + r * d)) % P256_N
    if s == 0:
        raise ValueError("nonce produced s == 0")
    if s > P256_N // 2:
        s = P256_N - s
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def p256_verify_prehash(pk: bytes, digest_32b: bytes, sig: bytes) -> bool:
    """Verify strict low-S raw r||s (64B) ECDSA-P256 over a 32-byte digest."""
    if len(sig) != 64 or len(digest_32b) != 32:
        return False
    Q = p256_decompress(pk)
    if Q is None:
        return False
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if not (1 <= r < P256_N and 1 <= s <= P256_N // 2):
        return False
    z = int.from_bytes(digest_32b, "big")
    w = pow(s, P256_N - 2, P256_N)
    u1 = (z * w) % P256_N
    u2 = (r * w) % P256_N
    pt = _p256_add(_p256_mul(u1, (P256_GX, P256_GY)), _p256_mul(u2, Q))
    if pt is None:
        return False
    return (pt[0] % P256_N) == r


# ---------------------------------------------------------------------------
# NIST P-384 (secp384r1) — SEC 1 compressed 49B + strict low-S 96B ECDSA
# ---------------------------------------------------------------------------

P384_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF
P384_A = P384_P - 3
P384_B = 0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF
P384_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
P384_GX = 0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7
P384_GY = 0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F


def _p384_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P384_P == 0:
            return None
        lam = ((3 * x1 * x1 + P384_A) * pow((2 * y1) % P384_P, P384_P - 2, P384_P)) % P384_P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % P384_P, P384_P - 2, P384_P)) % P384_P
    x3 = (lam * lam - x1 - x2) % P384_P
    y3 = (lam * (x1 - x3) - y1) % P384_P
    return (x3, y3)


def _p384_mul(k: int, pt: tuple[int, int]) -> tuple[int, int] | None:
    res = None
    cur: tuple[int, int] | None = pt
    k %= P384_N
    while k > 0:
        if k & 1:
            res = _p384_add(res, cur)
        cur = _p384_add(cur, cur)
        k >>= 1
    return res


def p384_decompress(pk: bytes) -> tuple[int, int] | None:
    if len(pk) != 49 or pk[0] not in (0x02, 0x03):
        return None
    x = int.from_bytes(pk[1:], "big")
    if x >= P384_P:
        return None
    rhs = (pow(x, 3, P384_P) + P384_A * x + P384_B) % P384_P
    # P384_P % 4 == 3 -> sqrt(rhs) = rhs^((P+1)//4) mod P
    y = pow(rhs, (P384_P + 1) // 4, P384_P)
    if (y * y) % P384_P != rhs:
        return None
    if (y & 1) != (pk[0] & 1):
        y = P384_P - y
    return (x, y)


def p384_compress(pt: tuple[int, int]) -> bytes:
    x, y = pt
    return bytes([0x02 | (y & 1)]) + x.to_bytes(48, "big")


def p384_pubkey_from_priv(d: int) -> bytes:
    if not (1 <= d < P384_N):
        raise ValueError("invalid P-384 private scalar")
    pt = _p384_mul(d, (P384_GX, P384_GY))
    if pt is None:
        raise ValueError("point at infinity")
    return p384_compress(pt)


def _rfc6979_p384_k(d: int, digest_48b: bytes) -> int:
    """RFC 6979 §3.2 deterministic ECDSA nonce generation for P-384 / SHA-384."""
    qlen = P384_N.bit_length()
    rlen = (qlen + 7) // 8
    x_oct = d.to_bytes(rlen, "big")
    z = int.from_bytes(digest_48b, "big") % P384_N
    h1_oct = z.to_bytes(rlen, "big")
    v = b"\x01" * 48
    k_mac = b"\x00" * 48
    k_mac = hmac.new(k_mac, v + b"\x00" + x_oct + h1_oct, hashlib.sha384).digest()
    v = hmac.new(k_mac, v, hashlib.sha384).digest()
    k_mac = hmac.new(k_mac, v + b"\x01" + x_oct + h1_oct, hashlib.sha384).digest()
    v = hmac.new(k_mac, v, hashlib.sha384).digest()
    while True:
        v = hmac.new(k_mac, v, hashlib.sha384).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < P384_N:
            return cand
        k_mac = hmac.new(k_mac, v + b"\x00", hashlib.sha384).digest()
        v = hmac.new(k_mac, v, hashlib.sha384).digest()


def p384_sign_prehash(d: int, digest_48b: bytes, k: int | None = None) -> bytes:
    """Sign a 48-byte SHA-384 digest with P-384, returning canonical low-S 96B raw r||s."""
    if not (1 <= d < P384_N) or len(digest_48b) != 48:
        raise ValueError("invalid P-384 signing input")
    z = int.from_bytes(digest_48b, "big")
    nonce = _rfc6979_p384_k(d, digest_48b) if k is None else k
    if not (1 <= nonce < P384_N):
        raise ValueError("invalid P-384 nonce")
    pt = _p384_mul(nonce, (P384_GX, P384_GY))
    if pt is None:
        raise ValueError("nonce produced infinity")
    r = pt[0] % P384_N
    if r == 0:
        raise ValueError("nonce produced r == 0")
    s = (pow(nonce, P384_N - 2, P384_N) * (z + r * d)) % P384_N
    if s == 0:
        raise ValueError("nonce produced s == 0")
    if s > P384_N // 2:
        s = P384_N - s
    return r.to_bytes(48, "big") + s.to_bytes(48, "big")


def p384_verify_prehash(pk: bytes, digest_48b: bytes, sig: bytes) -> bool:
    """Verify strict low-S raw r||s (96B) ECDSA-P384 over a 48-byte SHA-384 digest."""
    if len(sig) != 96 or len(digest_48b) != 48:
        return False
    Q = p384_decompress(pk)
    if Q is None:
        return False
    r = int.from_bytes(sig[:48], "big")
    s = int.from_bytes(sig[48:], "big")
    if not (1 <= r < P384_N and 1 <= s <= P384_N // 2):
        return False
    z = int.from_bytes(digest_48b, "big")
    w = pow(s, P384_N - 2, P384_N)
    u1 = (z * w) % P384_N
    u2 = (r * w) % P384_N
    pt = _p384_add(_p384_mul(u1, (P384_GX, P384_GY)), _p384_mul(u2, Q))
    if pt is None:
        return False
    return (pt[0] % P384_N) == r


# ---------------------------------------------------------------------------
# RFC 8017 RSASSA-PSS-3072 (SHA-384, MGF1-SHA-384, salt_len=48, e=65537)
# ---------------------------------------------------------------------------

RSA_PSS_3072_E = 65537
RSA_PSS_3072_MOD_BYTES = 384
RSA_PSS_3072_HASH_LEN = 48
RSA_PSS_3072_SALT_LEN = 48


def _mgf1_sha384(seed: bytes, length: int) -> bytes:
    out = bytearray()
    ctr = 0
    while len(out) < length:
        out.extend(hashlib.sha384(seed + struct.pack(">I", ctr)).digest())
        ctr += 1
    return bytes(out[:length])


def rsa_pss_3072_pubkey_n(pk: bytes) -> int | None:
    """Validate 384-byte big-endian exact 3072-bit odd RSA modulus for e = 65537."""
    if not isinstance(pk, (bytes, bytearray)) or len(pk) != RSA_PSS_3072_MOD_BYTES:
        return None
    n = int.from_bytes(pk, "big")
    if n.bit_length() != 3072 or (n & 1) != 1:
        return None
    if n % RSA_PSS_3072_E == 0:
        return None
    return n


def rsa_pss_3072_sign(n: int, d: int, msg: bytes, salt: bytes) -> bytes:
    """RFC 8017 §8.1.1 RSASSA-PSS-SIGN (3072-bit, SHA-384, MGF1-SHA-384, salt_len=48)."""
    if n.bit_length() != 3072 or (n & 1) == 0 or len(salt) != RSA_PSS_3072_SALT_LEN:
        raise ValueError("invalid RSA-PSS-3072 signing input")
    em_len = RSA_PSS_3072_MOD_BYTES
    h_len = RSA_PSS_3072_HASH_LEN
    s_len = RSA_PSS_3072_SALT_LEN
    m_hash = hashlib.sha384(msg).digest()
    m_prime = (b"\x00" * 8) + m_hash + salt
    h = hashlib.sha384(m_prime).digest()
    ps = b"\x00" * (em_len - s_len - h_len - 2)
    db = ps + b"\x01" + salt
    db_mask = _mgf1_sha384(h, em_len - h_len - 1)
    masked_db = bytearray(a ^ b for a, b in zip(db, db_mask))
    # emBits = modBits - 1 = 3071 -> clear leftmost 1 bit
    masked_db[0] &= 0x7F
    em = bytes(masked_db) + h + b"\xbc"
    m = int.from_bytes(em, "big")
    s = pow(m, d, n)
    return s.to_bytes(RSA_PSS_3072_MOD_BYTES, "big")


def rsa_pss_3072_verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    """RFC 8017 §8.1.2 RSASSA-PSS-VERIFY (3072-bit, SHA-384, MGF1-SHA-384, salt_len=48, e=65537)."""
    n = rsa_pss_3072_pubkey_n(pk)
    if n is None or len(sig) != RSA_PSS_3072_MOD_BYTES:
        return False
    s = int.from_bytes(sig, "big")
    if not (0 <= s < n):
        return False
    em_len = RSA_PSS_3072_MOD_BYTES
    h_len = RSA_PSS_3072_HASH_LEN
    s_len = RSA_PSS_3072_SALT_LEN
    m = pow(s, RSA_PSS_3072_E, n)
    em = m.to_bytes(em_len, "big")
    if em[-1] != 0xBC:
        return False
    db_len = em_len - h_len - 1
    masked_db = em[:db_len]
    h = em[db_len : em_len - 1]
    # emBits = 3071 -> leftmost 1 bit of maskedDB MUST be 0
    if (masked_db[0] & 0x80) != 0:
        return False
    db_mask = _mgf1_sha384(h, db_len)
    db = bytearray(a ^ b for a, b in zip(masked_db, db_mask))
    db[0] &= 0x7F
    ps_len = em_len - h_len - s_len - 2
    if any(b != 0 for b in db[:ps_len]) or db[ps_len] != 0x01:
        return False
    salt = bytes(db[ps_len + 1 :])
    m_hash = hashlib.sha384(msg).digest()
    m_prime = (b"\x00" * 8) + m_hash + salt
    h_prime = hashlib.sha384(m_prime).digest()
    return hmac.compare_digest(h, h_prime)


# ---------------------------------------------------------------------------
# RFC 8032 Ed25519 — Strict cofactorless, canonical encoding, non-small-order
# ---------------------------------------------------------------------------

ED_P = (1 << 255) - 19
ED_L = (1 << 252) + 27742317777372353535851937790883648493
ED_D = (-121665 * pow(121666, ED_P - 2, ED_P)) % ED_P
ED_I = pow(2, (ED_P - 1) // 4, ED_P)
ED_GY = (4 * pow(5, ED_P - 2, ED_P)) % ED_P


def _ed_recover_x(y: int, sign: int) -> int | None:
    if y >= ED_P:
        return None
    y2 = (y * y) % ED_P
    u = (y2 - 1) % ED_P
    v = (ED_D * y2 + 1) % ED_P
    x2 = (u * pow(v, ED_P - 2, ED_P)) % ED_P
    x = pow(x2, (ED_P + 3) // 8, ED_P)
    if (x * x - x2) % ED_P != 0:
        x = (x * ED_I) % ED_P
    if (x * x - x2) % ED_P != 0:
        return None
    if x == 0 and sign:
        return None
    if (x & 1) != sign:
        x = ED_P - x
    return x


ED_GX = _ed_recover_x(ED_GY, 0)
assert ED_GX is not None


def _ed_point_add(
    P: tuple[int, int, int, int], Q: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    X1, Y1, Z1, T1 = P
    X2, Y2, Z2, T2 = Q
    A = ((Y1 - X1) * (Y2 - X2)) % ED_P
    B = ((Y1 + X1) * (Y2 + X2)) % ED_P
    C = (2 * ED_D * T1 * T2) % ED_P
    D = (2 * Z1 * Z2) % ED_P
    E = (B - A) % ED_P
    F = (D - C) % ED_P
    G = (D + C) % ED_P
    H = (B + A) % ED_P
    return ((E * F) % ED_P, (G * H) % ED_P, (F * G) % ED_P, (E * H) % ED_P)


def _ed_scalar_mul(s: int, P: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    res = (0, 1, 1, 0)
    cur = P
    while s > 0:
        if s & 1:
            res = _ed_point_add(res, cur)
        cur = _ed_point_add(cur, cur)
        s >>= 1
    return res


def _ed_point_eq(P: tuple[int, int, int, int], Q: tuple[int, int, int, int]) -> bool:
    return (P[0] * Q[2] - Q[0] * P[2]) % ED_P == 0 and (P[1] * Q[2] - Q[1] * P[2]) % ED_P == 0


def _ed_decode_point(b: bytes) -> tuple[int, int, int, int] | None:
    if len(b) != 32:
        return None
    val = int.from_bytes(b, "little")
    sign = (val >> 255) & 1
    y = val & ((1 << 255) - 1)
    x = _ed_recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % ED_P)


def _ed_is_small_order(P: tuple[int, int, int, int]) -> bool:
    return _ed_point_eq(_ed_scalar_mul(8, P), (0, 1, 1, 0))


def _ed_encode_point(P: tuple[int, int, int, int]) -> bytes:
    inv_z = pow(P[2], ED_P - 2, ED_P)
    x = (P[0] * inv_z) % ED_P
    y = (P[1] * inv_z) % ED_P
    val = y | ((x & 1) << 255)
    return val.to_bytes(32, "little")


def _ed_clamp_scalar(h32: bytes) -> int:
    b = bytearray(h32)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(bytes(b), "little")


def ed25519_pubkey_from_seed(seed_32b: bytes) -> bytes:
    """Derive 32-byte RFC 8032 Ed25519 public key from 32-byte seed."""
    if len(seed_32b) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = hashlib.sha512(seed_32b).digest()
    a = _ed_clamp_scalar(h[:32])
    B = (ED_GX, ED_GY, 1, (ED_GX * ED_GY) % ED_P)
    return _ed_encode_point(_ed_scalar_mul(a, B))


def ed25519_sign_strict(seed_32b: bytes, msg: bytes) -> bytes:
    """RFC 8032 §5.1.6 deterministic Ed25519 signature (64B: R || S)."""
    if len(seed_32b) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = hashlib.sha512(seed_32b).digest()
    a = _ed_clamp_scalar(h[:32])
    prefix = h[32:]
    B = (ED_GX, ED_GY, 1, (ED_GX * ED_GY) % ED_P)
    pk = _ed_encode_point(_ed_scalar_mul(a, B))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % ED_L
    R_bytes = _ed_encode_point(_ed_scalar_mul(r, B))
    k = int.from_bytes(hashlib.sha512(R_bytes + pk + msg).digest(), "little") % ED_L
    S = (r + k * a) % ED_L
    return R_bytes + S.to_bytes(32, "little")


def ed25519_pubkey_valid(pk: bytes) -> bool:
    P = _ed_decode_point(pk)
    return P is not None and not _ed_is_small_order(P)


def ed25519_verify_strict(pk: bytes, msg: bytes, sig: bytes) -> bool:
    """Strict RFC 8032 Ed25519: canonical A & R, non-small-order A & R, canonical S < L, [S]B == R + [k]A."""
    if len(pk) != 32 or len(sig) != 64:
        return False
    A = _ed_decode_point(pk)
    if A is None or _ed_is_small_order(A):
        return False
    R_bytes, S_bytes = sig[:32], sig[32:]
    R = _ed_decode_point(R_bytes)
    if R is None or _ed_is_small_order(R):
        return False
    S = int.from_bytes(S_bytes, "little")
    if S >= ED_L:
        return False
    k = int.from_bytes(hashlib.sha512(R_bytes + pk + msg).digest(), "little") % ED_L
    B = (ED_GX, ED_GY, 1, (ED_GX * ED_GY) % ED_P)
    lhs = _ed_scalar_mul(S, B)
    rhs = _ed_point_add(R, _ed_scalar_mul(k, A))
    return _ed_point_eq(lhs, rhs)


# ---------------------------------------------------------------------------
# NIST FIPS 204 ML-DSA (ml-dsa-44, ml-dsa-65, ml-dsa-87) — Pure-Python Verify
# ---------------------------------------------------------------------------

MLDSA_Q = 8380417
MLDSA_D = 13
MLDSA_N = 256
MLDSA_ZETA = 1753

MLDSA_PARAMS: dict[str, dict[str, int]] = {
    "ml-dsa-44": {
        "k": 4, "l": 4, "tau": 39, "lam": 128,
        "gamma1": 1 << 17, "gamma2": (MLDSA_Q - 1) // 88,
        "beta": 78, "omega": 80, "pk_len": 1312, "sig_len": 2420,
    },
    "ml-dsa-65": {
        "k": 6, "l": 5, "tau": 49, "lam": 192,
        "gamma1": 1 << 19, "gamma2": (MLDSA_Q - 1) // 32,
        "beta": 196, "omega": 55, "pk_len": 1952, "sig_len": 3309,
    },
    "ml-dsa-87": {
        "k": 8, "l": 7, "tau": 60, "lam": 256,
        "gamma1": 1 << 19, "gamma2": (MLDSA_Q - 1) // 32,
        "beta": 120, "omega": 75, "pk_len": 2592, "sig_len": 4627,
    },
}


def _bitrev8(x: int) -> int:
    r = 0
    for _ in range(8):
        r = (r << 1) | (x & 1)
        x >>= 1
    return r


MLDSA_ZETAS = [pow(MLDSA_ZETA, _bitrev8(i), MLDSA_Q) for i in range(256)]
MLDSA_INV256 = pow(256, MLDSA_Q - 2, MLDSA_Q)


def _ntt(a: list[int]) -> list[int]:
    w = list(a)
    m = 0
    length = 128
    while length >= 1:
        start = 0
        while start < 256:
            m += 1
            zeta = MLDSA_ZETAS[m]
            for j in range(start, start + length):
                t = (zeta * w[j + length]) % MLDSA_Q
                w[j + length] = (w[j] - t) % MLDSA_Q
                w[j] = (w[j] + t) % MLDSA_Q
            start += 2 * length
        length //= 2
    return w


def _inv_ntt(a: list[int]) -> list[int]:
    w = list(a)
    m = 256
    length = 1
    while length < 256:
        start = 0
        while start < 256:
            m -= 1
            zeta = -MLDSA_ZETAS[m]
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % MLDSA_Q
                w[j + length] = (zeta * (t - w[j + length])) % MLDSA_Q
            start += 2 * length
        length *= 2
    return [(x * MLDSA_INV256) % MLDSA_Q for x in w]


def _rej_ntt_poly(rho: bytes, s_byte: int, r_byte: int) -> list[int]:
    # FIPS 204 Algorithm 30 RejNTTPoly using SHAKE128(rho || s || r)
    out: list[int] = []
    # 840 bytes is virtually always sufficient for 256 coeffs; extend if ever needed
    buf_len = 840
    seed = rho + bytes([s_byte, r_byte])
    while len(out) < 256:
        stream = hashlib.shake_128(seed).digest(buf_len)
        out = []
        idx = 0
        while len(out) < 256 and idx + 3 <= len(stream):
            z = stream[idx] | (stream[idx + 1] << 8) | ((stream[idx + 2] & 0x7F) << 16)
            idx += 3
            if z < MLDSA_Q:
                out.append(z)
        buf_len *= 2
    return out


def _sample_in_ball(c_tilde: bytes, tau: int) -> list[int]:
    # FIPS 204 Algorithm 29 SampleInBall using SHAKE256(c_tilde)
    stream = hashlib.shake_256(c_tilde).digest(272)
    h = int.from_bytes(stream[:8], "little")
    c = [0] * 256
    idx = 8
    for i in range(256 - tau, 256):
        while True:
            if idx >= len(stream):
                stream = hashlib.shake_256(c_tilde).digest(len(stream) * 2)
            j = stream[idx]
            idx += 1
            if j <= i:
                break
        c[i] = c[j]
        c[j] = 1 - 2 * (h & 1)
        h >>= 1
    return [x % MLDSA_Q for x in c]


def _unpack_t1(data: bytes, k: int) -> list[list[int]]:
    # 10 bits per coefficient, 320 bytes per poly
    polys: list[list[int]] = []
    for i in range(k):
        chunk = data[i * 320 : (i + 1) * 320]
        p = [0] * 256
        for j in range(64):
            b0, b1, b2, b3, b4 = chunk[5 * j : 5 * j + 5]
            p[4 * j + 0] = (b0 | (b1 << 8)) & 0x3FF
            p[4 * j + 1] = ((b1 >> 2) | (b2 << 6)) & 0x3FF
            p[4 * j + 2] = ((b2 >> 4) | (b3 << 4)) & 0x3FF
            p[4 * j + 3] = ((b3 >> 6) | (b4 << 2)) & 0x3FF
        polys.append(p)
    return polys


def _unpack_z(data: bytes, l: int, gamma1: int) -> list[list[int]]:
    polys: list[list[int]] = []
    if gamma1 == (1 << 17):
        # 18 bits per coeff, 576 bytes per poly
        for i in range(l):
            chunk = data[i * 576 : (i + 1) * 576]
            p = [0] * 256
            for j in range(64):
                b = chunk[9 * j : 9 * j + 9]
                v0 = b[0] | (b[1] << 8) | ((b[2] & 0x03) << 16)
                v1 = (b[2] >> 2) | (b[3] << 6) | ((b[4] & 0x0F) << 14)
                v2 = (b[4] >> 4) | (b[5] << 4) | ((b[6] & 0x3F) << 12)
                v3 = (b[6] >> 6) | (b[7] << 2) | (b[8] << 10)
                p[4 * j + 0] = gamma1 - v0
                p[4 * j + 1] = gamma1 - v1
                p[4 * j + 2] = gamma1 - v2
                p[4 * j + 3] = gamma1 - v3
            polys.append(p)
    else:
        # gamma1 == 2^19: 20 bits per coeff, 640 bytes per poly
        for i in range(l):
            chunk = data[i * 640 : (i + 1) * 640]
            p = [0] * 256
            for j in range(128):
                b = chunk[5 * j : 5 * j + 5]
                v0 = b[0] | (b[1] << 8) | ((b[2] & 0x0F) << 16)
                v1 = (b[2] >> 4) | (b[3] << 4) | (b[4] << 12)
                p[2 * j + 0] = gamma1 - v0
                p[2 * j + 1] = gamma1 - v1
            polys.append(p)
    return polys


def _unpack_hint(y: bytes, k: int, omega: int) -> list[list[int]] | None:
    if len(y) != omega + k:
        return None
    h = [[0] * 256 for _ in range(k)]
    index = 0
    for i in range(k):
        limit = y[omega + i]
        if limit < index or limit > omega:
            return None
        first = index
        while index < limit:
            if index > first and y[index - 1] >= y[index]:
                return None
            h[i][y[index]] = 1
            index += 1
    for i in range(index, omega):
        if y[i] != 0:
            return None
    return h


def _use_hint(h_bit: int, r: int, gamma2: int) -> int:
    # FIPS 204 Algorithm 36 Decompose + Algorithm 40 UseHint
    r_plus = r % MLDSA_Q
    two_g2 = 2 * gamma2
    r0 = r_plus % two_g2
    if r0 > gamma2:
        r0 -= two_g2
    if r_plus - r0 == MLDSA_Q - 1:
        r1 = 0
        r0 -= 1
    else:
        r1 = (r_plus - r0) // two_g2
    m = (MLDSA_Q - 1) // two_g2
    if h_bit == 1:
        if r0 > 0:
            return (r1 + 1) % m
        return (r1 - 1) % m
    return r1


def _pack_w1(w1: list[list[int]], gamma2: int) -> bytes:
    out = bytearray()
    if gamma2 == (MLDSA_Q - 1) // 88:
        # 6 bits per coeff (0..43) -> 192 bytes per poly
        for p in w1:
            for j in range(64):
                c0, c1, c2, c3 = p[4 * j : 4 * j + 4]
                out.append(c0 | ((c1 & 0x03) << 6))
                out.append((c1 >> 2) | ((c2 & 0x0F) << 4))
                out.append((c2 >> 4) | (c3 << 2))
    else:
        # 4 bits per coeff (0..15) -> 128 bytes per poly
        for p in w1:
            for j in range(128):
                out.append(p[2 * j] | (p[2 * j + 1] << 4))
    return bytes(out)


def mldsa_verify(alg: str, pk: bytes, msg: bytes, sig: bytes, ctx: bytes = b"") -> bool:
    """NIST FIPS 204 §5.3 ML-DSA.Verify(pk, M, sig, ctx)."""
    p = MLDSA_PARAMS.get(alg)
    if p is None or len(ctx) > 255 or len(pk) != p["pk_len"] or len(sig) != p["sig_len"]:
        return False
    k, l, tau, lam = p["k"], p["l"], p["tau"], p["lam"]
    gamma1, gamma2, beta, omega = p["gamma1"], p["gamma2"], p["beta"], p["omega"]

    # Unpack pk = rho (32B) || t1
    rho = pk[:32]
    t1 = _unpack_t1(pk[32:], k)

    # Unpack sig = c_tilde (lam//4 B) || z || hint
    ct_len = lam // 4
    z_poly_bytes = 576 if gamma1 == (1 << 17) else 640
    z_end = ct_len + l * z_poly_bytes
    c_tilde = sig[:ct_len]
    z = _unpack_z(sig[ct_len:z_end], l, gamma1)
    h = _unpack_hint(sig[z_end:], k, omega)
    if h is None:
        return False

    # Check ||z||_inf < gamma1 - beta
    bound = gamma1 - beta
    for poly in z:
        for coef in poly:
            if abs(coef) >= bound:
                return False

    # FIPS 204 §5.3 external domain separation M' = 0x00 || len(ctx) || ctx || M
    tr = hashlib.shake_256(pk).digest(64)
    m_prime = b"\x00" + bytes([len(ctx)]) + ctx + msg
    mu = hashlib.shake_256(tr + m_prime).digest(64)

    # c = SampleInBall(c_tilde), c_hat = NTT(c)
    c_hat = _ntt(_sample_in_ball(c_tilde, tau))
    z_hat = [_ntt([coef % MLDSA_Q for coef in poly]) for poly in z]

    # Compute w'_approx = NTT^-1(A_hat * z_hat - c_hat * NTT(t1 * 2^d))
    w1: list[list[int]] = []
    for i in range(k):
        acc = [0] * 256
        for j in range(l):
            a_ij = _rej_ntt_poly(rho, j, i)
            zj = z_hat[j]
            for idx in range(256):
                acc[idx] = (acc[idx] + a_ij[idx] * zj[idx]) % MLDSA_Q
        t1_scaled_hat = _ntt([(coef << MLDSA_D) % MLDSA_Q for coef in t1[i]])
        for idx in range(256):
            acc[idx] = (acc[idx] - c_hat[idx] * t1_scaled_hat[idx]) % MLDSA_Q
        w_approx = _inv_ntt(acc)
        w1.append([_use_hint(h[i][idx], w_approx[idx], gamma2) for idx in range(256)])

    c_tilde_prime = hashlib.shake_256(mu + _pack_w1(w1, gamma2)).digest(ct_len)
    return hmac.compare_digest(c_tilde, c_tilde_prime)


# ---------------------------------------------------------------------------
# NIST FIPS 205 SLH-DSA-SHA2 (slh-dsa-sha2-128s, slh-dsa-sha2-192s) — Verify
# ---------------------------------------------------------------------------

SLHDSA_PARAMS: dict[str, dict[str, int]] = {
    "slh-dsa-sha2-128s": {
        "n": 16, "h": 63, "d": 7, "hp": 9, "a": 12, "k": 14, "lg_w": 4, "m": 30,
        "pk_len": 32, "sig_len": 7856,
    },
    "slh-dsa-sha2-192s": {
        "n": 24, "h": 63, "d": 7, "hp": 9, "a": 14, "k": 17, "lg_w": 4, "m": 39,
        "pk_len": 48, "sig_len": 16224,
    },
}


def _mgf1_sha256(seed: bytes, length: int) -> bytes:
    out = bytearray()
    ctr = 0
    while len(out) < length:
        out.extend(hashlib.sha256(seed + struct.pack(">I", ctr)).digest())
        ctr += 1
    return bytes(out[:length])


def _mgf1_sha512(seed: bytes, length: int) -> bytes:
    out = bytearray()
    ctr = 0
    while len(out) < length:
        out.extend(hashlib.sha512(seed + struct.pack(">I", ctr)).digest())
        ctr += 1
    return bytes(out[:length])


def _adrs_compressed(
    layer: int, tree: int, typ: int, kp: int = 0, chain: int = 0, h_idx: int = 0
) -> bytes:
    # FIPS 205 §11.2.1 22-byte compressed ADRS^c:
    # layer (1B) || tree (8B BE) || type (1B) || kp (4B BE) || chain/tree_h (4B BE) || hash/tree_idx (4B BE)
    return struct.pack(">BQBIII", layer, tree, typ, kp, chain, h_idx)


def _slh_f(pk_seed: bytes, adrs_c: bytes, m1: bytes, n: int) -> bytes:
    # FIPS 205 §11.2.1 F = Trunc_n(SHA-256(PK.seed || toByte(0, 64-n) || ADRSc || M1))
    return hashlib.sha256(pk_seed + b"\x00" * (64 - n) + adrs_c + m1).digest()[:n]


def _slh_h_or_tl(pk_seed: bytes, adrs_c: bytes, m_cat: bytes, n: int) -> bytes:
    # FIPS 205 §11.2.1: Cat-1 (n==16) uses SHA-256 + pad(64-n); Cat-3/5 (n>=24) uses SHA-512 + pad(128-n)
    if n == 16:
        return hashlib.sha256(pk_seed + b"\x00" * (64 - n) + adrs_c + m_cat).digest()[:n]
    return hashlib.sha512(pk_seed + b"\x00" * (128 - n) + adrs_c + m_cat).digest()[:n]


def _slh_h_msg(r: bytes, pk_seed: bytes, pk_root: bytes, m_prime: bytes, n: int, m_len: int) -> bytes:
    # FIPS 205 §11.2.1: Cat-1 uses MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M'), m)
    # Cat-3/5 uses MGF1-SHA-512(R || PK.seed || SHA-512(R || PK.seed || PK.root || M'), m)
    if n == 16:
        inner = hashlib.sha256(r + pk_seed + pk_root + m_prime).digest()
        return _mgf1_sha256(r + pk_seed + inner, m_len)
    inner = hashlib.sha512(r + pk_seed + pk_root + m_prime).digest()
    return _mgf1_sha512(r + pk_seed + inner, m_len)


def _base_2b(x: bytes, b: int, out_len: int) -> list[int]:
    in_idx = 0
    bits = 0
    total = 0
    out: list[int] = []
    mask = (1 << b) - 1
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) | x[in_idx]
            in_idx += 1
            bits += 8
        bits -= b
        out.append((total >> bits) & mask)
    return out


def _wots_pk_from_sig(
    sig_wots: bytes, msg: bytes, pk_seed: bytes, layer: int, tree: int, kp: int, n: int
) -> bytes:
    # lg_w = 4 -> w = 16, len1 = 2*n, len2 = 3, len = 2*n + 3
    len1 = 2 * n
    len2 = 3
    w_len = len1 + len2
    msg_vals = _base_2b(msg, 4, len1)
    csum = sum(15 - v for v in msg_vals)
    # csum << (8 - ((len2 * 4) % 8)) == csum << 4, encoded in ceil(12/8)=2 bytes
    csum_bytes = (csum << 4).to_bytes(2, "big")
    msg_vals.extend(_base_2b(csum_bytes, 4, len2))

    tmp = bytearray()
    for i in range(w_len):
        val = sig_wots[i * n : (i + 1) * n]
        start = msg_vals[i]
        for step in range(start, 15):
            adrs_c = _adrs_compressed(layer, tree, 0, kp=kp, chain=i, h_idx=step)
            val = _slh_f(pk_seed, adrs_c, val, n)
        tmp.extend(val)
    adrs_pk = _adrs_compressed(layer, tree, 1, kp=kp, chain=0, h_idx=0)
    return _slh_h_or_tl(pk_seed, adrs_pk, bytes(tmp), n)


def _fors_pk_from_sig(
    sig_fors: bytes, md: bytes, pk_seed: bytes, tree: int, kp: int, n: int, k: int, a: int
) -> bytes:
    indices = _base_2b(md, a, k)
    roots = bytearray()
    off = 0
    for i in range(k):
        sk = sig_fors[off : off + n]
        off += n
        auth = [sig_fors[off + j * n : off + (j + 1) * n] for j in range(a)]
        off += a * n
        idx_leaf = (i << a) + indices[i]
        adrs_leaf = _adrs_compressed(0, tree, 3, kp=kp, chain=0, h_idx=idx_leaf)
        node = _slh_f(pk_seed, adrs_leaf, sk, n)
        tree_idx = idx_leaf
        for j in range(a):
            sib = auth[j]
            is_right = (indices[i] >> j) & 1
            tree_idx >>= 1
            adrs_node = _adrs_compressed(0, tree, 3, kp=kp, chain=j + 1, h_idx=tree_idx)
            if is_right:
                node = _slh_h_or_tl(pk_seed, adrs_node, sib + node, n)
            else:
                node = _slh_h_or_tl(pk_seed, adrs_node, node + sib, n)
        roots.extend(node)
    adrs_pk = _adrs_compressed(0, tree, 4, kp=kp, chain=0, h_idx=0)
    return _slh_h_or_tl(pk_seed, adrs_pk, bytes(roots), n)


def slhdsa_verify(alg: str, pk: bytes, msg: bytes, sig: bytes, ctx: bytes = b"") -> bool:
    """NIST FIPS 205 §10.3 SLH-DSA.Verify(M, sig, ctx, pk) for SHA2-128s / SHA2-192s."""
    p = SLHDSA_PARAMS.get(alg)
    if p is None or len(ctx) > 255 or len(pk) != p["pk_len"] or len(sig) != p["sig_len"]:
        return False
    n, h, d, hp, a, k, m_len = p["n"], p["h"], p["d"], p["hp"], p["a"], p["k"], p["m"]
    pk_seed, pk_root = pk[:n], pk[n:]
    r = sig[:n]
    fors_bytes = k * (1 + a) * n
    sig_fors = sig[n : n + fors_bytes]
    sig_ht = sig[n + fors_bytes :]

    # FIPS 205 §10.3 M' = 0x00 || len(ctx) || ctx || M
    m_prime = b"\x00" + bytes([len(ctx)]) + ctx + msg
    digest = _slh_h_msg(r, pk_seed, pk_root, m_prime, n, m_len)

    ka_bytes = (k * a + 7) // 8
    tree_bits = h - hp
    tree_bytes = (tree_bits + 7) // 8
    leaf_bytes = (hp + 7) // 8
    md = digest[:ka_bytes]
    idx_tree = int.from_bytes(digest[ka_bytes : ka_bytes + tree_bytes], "big") & ((1 << tree_bits) - 1)
    idx_leaf = int.from_bytes(digest[ka_bytes + tree_bytes : ka_bytes + tree_bytes + leaf_bytes], "big") & ((1 << hp) - 1)

    node = _fors_pk_from_sig(sig_fors, md, pk_seed, idx_tree, idx_leaf, n, k, a)

    # Hypertree verification across d layers
    w_len = 2 * n + 3
    xmss_len = (w_len + hp) * n
    for layer in range(d):
        sig_xmss = sig_ht[layer * xmss_len : (layer + 1) * xmss_len]
        sig_wots = sig_xmss[: w_len * n]
        auth = [sig_xmss[w_len * n + j * n : w_len * n + (j + 1) * n] for j in range(hp)]
        cur = _wots_pk_from_sig(sig_wots, node, pk_seed, layer, idx_tree, idx_leaf, n)
        t_idx = idx_leaf
        for j in range(hp):
            sib = auth[j]
            is_right = (idx_leaf >> j) & 1
            t_idx >>= 1
            adrs_node = _adrs_compressed(layer, idx_tree, 2, kp=0, chain=j + 1, h_idx=t_idx)
            if is_right:
                cur = _slh_h_or_tl(pk_seed, adrs_node, sib + cur, n)
            else:
                cur = _slh_h_or_tl(pk_seed, adrs_node, cur + sib, n)
        node = cur
        idx_leaf = idx_tree & ((1 << hp) - 1)
        idx_tree >>= hp

    return hmac.compare_digest(node, pk_root)


# ---------------------------------------------------------------------------
# Unified Curator v2 / PQC Signature Verification API (SPEC-01, DEC-28)
# ---------------------------------------------------------------------------

def _ssh_str(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def _read_ssh_str(buf: bytes, off: int) -> tuple[bytes, int] | None:
    if off + 4 > len(buf):
        return None
    n = struct.unpack(">I", buf[off : off + 4])[0]
    end = off + 4 + n
    if end > len(buf):
        return None
    return (buf[off + 4 : end], end)


def sshsig_ed25519_preimage_from_sha512(namespace: str, payload_sha512_64b: bytes) -> bytes:
    """Exact OpenSSH PROTOCOL.sshsig M_sshsig blob from a 64-byte SHA-512 payload digest."""
    return (
        b"SSHSIG"
        + _ssh_str(namespace.encode("utf-8"))
        + _ssh_str(b"")
        + _ssh_str(b"sha512")
        + _ssh_str(payload_sha512_64b)
    )


def sshsig_composite_preimage_from_sha512(namespace: str, payload_sha512_64b: bytes) -> bytes:
    """Exact OpenSSH 10.6 PROTOCOL.sshsig + draft-miller-sshm-mldsa44-ed25519-composite-sigs-00 M' preimage."""
    m_sshsig = sshsig_ed25519_preimage_from_sha512(namespace, payload_sha512_64b)
    return (
        b"CompositeAlgorithmSignatures2025"
        + b"COMPSIG-MLDSA44-Ed25519-SHA512"
        + b"\x00"
        + hashlib.sha512(m_sshsig).digest()
    )


def sshsig_ed25519_preimage(namespace: str, signing_digest: bytes) -> bytes:
    """Exact OpenSSH PROTOCOL.sshsig M_sshsig blob for ssh-ed25519 (32B digest_32B) or ssh-mldsa44-ed25519 (64B signing_digest_512)."""
    return sshsig_ed25519_preimage_from_sha512(namespace, hashlib.sha512(signing_digest).digest())


def sshsig_composite_preimage(namespace: str, signing_digest: bytes) -> bytes:
    """Exact OpenSSH 10.6 PROTOCOL.sshsig + draft-miller-sshm-mldsa44-ed25519-composite-sigs-00 M' preimage."""
    return sshsig_composite_preimage_from_sha512(namespace, hashlib.sha512(signing_digest).digest())


def build_git_sshsig_armor(
    alg: str,
    pk_raw: bytes,
    sig_raw: bytes,
    namespace: str = "git",
    hash_algorithm: str = "sha512",
) -> str:
    """Build a canonical armored OpenSSH SSHSIG block (70-col RFC 4648 base64, LF-only)."""
    if alg not in VALID_GIT_SSHSIG_ALGS:
        raise ValueError(f"unsupported SSHSIG alg: {alg}")
    alg_b = alg.encode("ascii")
    pk_blob = _ssh_str(alg_b) + _ssh_str(pk_raw)
    sig_blob = _ssh_str(alg_b) + _ssh_str(sig_raw)
    wire = (
        b"SSHSIG"
        + struct.pack(">I", 1)
        + _ssh_str(pk_blob)
        + _ssh_str(namespace.encode("utf-8"))
        + _ssh_str(b"")
        + _ssh_str(hash_algorithm.encode("ascii"))
        + _ssh_str(sig_blob)
    )
    b64 = base64.b64encode(wire).decode("ascii")
    wrapped = [b64[i : i + 70] for i in range(0, len(b64), 70)]
    return "\n".join([SSHSIG_ARMOR_BEGIN, *wrapped, SSHSIG_ARMOR_END]) + "\n"


def parse_sshsig_armor(armor_text: str) -> dict[str, Any] | None:
    """Strictly parse -----BEGIN SSH SIGNATURE-----...-----END SSH SIGNATURE----- into binary SSHSIG fields."""
    if not isinstance(armor_text, str) or not armor_text or "\r" in armor_text or "\x00" in armor_text:
        return None
    body_str = armor_text[:-1] if armor_text.endswith("\n") else armor_text
    lines = body_str.split("\n")
    if len(lines) < 3 or lines[0] != SSHSIG_ARMOR_BEGIN or lines[-1] != SSHSIG_ARMOR_END:
        return None
    b64_lines = lines[1:-1]
    if any((not ln or " " in ln or "\t" in ln or ln.startswith("-----")) for ln in b64_lines):
        return None
    b64_joined = "".join(b64_lines)
    if not b64_joined or len(b64_joined) % 4 != 0:
        return None
    try:
        wire = base64.b64decode(b64_joined, validate=True)
    except Exception:
        return None
    if base64.b64encode(wire).decode("ascii") != b64_joined:
        return None
    if len(wire) < 10 or wire[:6] != b"SSHSIG":
        return None
    version = struct.unpack(">I", wire[6:10])[0]
    if version != 1:
        return None
    off = 10
    r_pk = _read_ssh_str(wire, off)
    if r_pk is None:
        return None
    pk_blob, off = r_pk
    r_ns = _read_ssh_str(wire, off)
    if r_ns is None:
        return None
    ns_b, off = r_ns
    r_res = _read_ssh_str(wire, off)
    if r_res is None:
        return None
    res_b, off = r_res
    r_hash = _read_ssh_str(wire, off)
    if r_hash is None:
        return None
    hash_b, off = r_hash
    r_sig = _read_ssh_str(wire, off)
    if r_sig is None:
        return None
    sig_blob, off = r_sig
    if off != len(wire):
        return None
    try:
        namespace = ns_b.decode("utf-8")
        hash_alg = hash_b.decode("ascii")
    except UnicodeDecodeError:
        return None
    r_kt = _read_ssh_str(pk_blob, 0)
    r_st = _read_ssh_str(sig_blob, 0)
    if r_kt is None or r_st is None:
        return None
    kt_b, kt_off = r_kt
    st_b, st_off = r_st
    try:
        key_type = kt_b.decode("ascii")
        sig_type = st_b.decode("ascii")
    except UnicodeDecodeError:
        return None
    if key_type != sig_type:
        return None
    if key_type not in VALID_GIT_SSHSIG_ALGS:
        return {
            "alg": key_type,
            "namespace": namespace,
            "reserved": res_b,
            "hash_algorithm": hash_alg,
            "unsupported": True,
        }
    r_raw_pk = _read_ssh_str(pk_blob, kt_off)
    r_raw_sig = _read_ssh_str(sig_blob, st_off)
    if r_raw_pk is None or r_raw_sig is None:
        return None
    raw_pk, pk_end = r_raw_pk
    raw_sig, sig_end = r_raw_sig
    if pk_end != len(pk_blob) or sig_end != len(sig_blob):
        return None
    return {
        "alg": key_type,
        "namespace": namespace,
        "reserved": res_b,
        "hash_algorithm": hash_alg,
        "pubkey_raw": raw_pk,
        "sig_raw": raw_sig,
        "unsupported": False,
    }


_GIT_COMMIT_TREE_RE = re.compile(rb"^tree (?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
_GIT_COMMIT_PARENT_SHA1_RE = re.compile(rb"^parent [0-9a-f]{40}\Z")
_GIT_COMMIT_PARENT_SHA256_RE = re.compile(rb"^parent [0-9a-f]{64}\Z")
_GIT_TAG_OBJECT_RE = re.compile(rb"^object (?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
_GIT_TAG_TYPE_RE = re.compile(rb"^type (?:commit|tree|blob|tag)\Z")
_GIT_COMMIT_FORBIDDEN_HDRS = frozenset({b"object", b"type", b"tag", b"tagger", b"gpgsig", b"gpgsig-sha256"})


def extract_git_armored_sshsig(raw_object: bytes, kind: str) -> tuple[bytes, str] | None:
    """Extract unsigned M_git bytes and armored signature block from a raw Git commit or tag object (DEC-16, DEC-30)."""
    if not isinstance(raw_object, (bytes, bytearray)) or kind not in ("commit", "tag"):
        return None
    raw = bytes(raw_object)
    sep = raw.find(b"\n\n")
    if sep == -1:
        return None
    headers = raw[:sep]
    if b"\r" in headers or b"\x00" in headers:
        return None
    body = raw[sep + 2 :]
    if kind == "commit":
        hlines = headers.split(b"\n")
        # NEW-C1A-M3 / DEC-30: enforce canonical header order (hlines[0] == tree) BEFORE stripping gpgsig/gpgsig-sha256
        if not hlines or not _GIT_COMMIT_TREE_RE.match(hlines[0]):
            return None
        tree_hex_len = len(hlines[0]) - 5  # 40 (SHA-1) or 64 (SHA-256)
        if tree_hex_len == 40:
            expected_sig_hdr = b"gpgsig "
            forbidden_sig_hdr = b"gpgsig-sha256 "
            parent_re = _GIT_COMMIT_PARENT_SHA1_RE
        elif tree_hex_len == 64:
            expected_sig_hdr = b"gpgsig-sha256 "
            forbidden_sig_hdr = b"gpgsig "
            parent_re = _GIT_COMMIT_PARENT_SHA256_RE
        else:
            return None
        kept: list[bytes] = []
        armor_lines: list[bytes] | None = None
        i = 0
        while i < len(hlines):
            ln = hlines[i]
            if ln.startswith(expected_sig_hdr):
                if armor_lines is not None:
                    return None
                armor_lines = [ln[len(expected_sig_hdr) :]]
                i += 1
                while i < len(hlines) and hlines[i].startswith(b" "):
                    armor_lines.append(hlines[i][1:])
                    i += 1
                continue
            if ln.startswith(forbidden_sig_hdr) or ln in (b"gpgsig", b"gpgsig-sha256"):
                return None
            kept.append(ln)
            i += 1
        # Reject missing armor or empty continuation lines (e.g., trailing " \n" after -----END SSH SIGNATURE-----)
        if not armor_lines or any(al == b"" for al in armor_lines):
            return None
        # Validate canonical Git commit header structure (blocks tag-as-commit replay & arbitrary non-Git blobs)
        if not kept or not _GIT_COMMIT_TREE_RE.match(kept[0]):
            return None
        tree_count = 0
        author_count = 0
        committer_count = 0
        for ln in kept:
            if not ln:
                return None
            if ln.startswith(b" "):
                continue
            hdr = ln.split(b" ", 1)[0]
            if hdr in _GIT_COMMIT_FORBIDDEN_HDRS:
                return None
            if hdr == b"tree":
                if not _GIT_COMMIT_TREE_RE.match(ln):
                    return None
                tree_count += 1
            elif hdr == b"parent":
                if not parent_re.match(ln):
                    return None
            elif hdr == b"author":
                if not ln.startswith(b"author ") or len(ln) <= 7:
                    return None
                author_count += 1
            elif hdr == b"committer":
                if not ln.startswith(b"committer ") or len(ln) <= 10:
                    return None
                committer_count += 1
        if tree_count != 1 or author_count != 1 or committer_count != 1:
            return None
        try:
            armor_text = b"\n".join(armor_lines).decode("utf-8")
        except UnicodeDecodeError:
            return None
        unsigned_bytes = b"\n".join(kept) + b"\n\n" + body
        return (unsigned_bytes, armor_text)

    # kind == "tag": require exact canonical Git tag headers (object, type, tag, tagger) before blank line + body
    hlines = headers.split(b"\n")
    if (
        len(hlines) != 4
        or not _GIT_TAG_OBJECT_RE.match(hlines[0])
        or not _GIT_TAG_TYPE_RE.match(hlines[1])
        or not hlines[2].startswith(b"tag ")
        or len(hlines[2]) <= 4
        or not hlines[3].startswith(b"tagger ")
        or len(hlines[3]) <= 7
    ):
        return None
    # Trailing armored block starts at a line boundary inside body
    idx = body.rfind(b"\n-----BEGIN ")
    if idx != -1:
        armor_start = idx + 1
    elif body.startswith(b"-----BEGIN "):
        armor_start = 0
    else:
        return None
    armor_bytes = body[armor_start:]
    if b"\r" in armor_bytes or b"\x00" in armor_bytes:
        return None
    try:
        armor_text = armor_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None
    # NEW-C1A-M3: require trailing '\n' at end of tag armor
    if not armor_text.endswith("\n"):
        return None
    unsigned_bytes = headers + b"\n\n" + body[:armor_start]
    return (unsigned_bytes, armor_text)


def verify_git_sshsig_sha512_bytes(
    alg: str,
    pk_raw: bytes,
    sig_raw: bytes,
    payload_sha512_64b: bytes,
    namespace: str = "git",
) -> tuple[bool, str | None]:
    """Verify Core-native Git SSHSIG over 64-byte SHA-512(M_git) strictly segregated to namespace='git'."""
    if not isinstance(payload_sha512_64b, (bytes, bytearray)) or len(payload_sha512_64b) != 64:
        return (False, "CRYPTO_DIGEST_MISMATCH")
    if not isinstance(namespace, str) or namespace != "git":
        return (False, "CRYPTO_SIGNATURE_INVALID")
    if not isinstance(pk_raw, (bytes, bytearray)):
        return (False, "CRYPTO_KEY_INVALID")
    if not isinstance(sig_raw, (bytes, bytearray)):
        return (False, "CRYPTO_SIGNATURE_INVALID")
    pk_raw = bytes(pk_raw)
    sig_raw = bytes(sig_raw)
    payload_sha512_64b = bytes(payload_sha512_64b)

    if alg == "ssh-mldsa44-ed25519":
        if len(pk_raw) != 1344:
            return (False, "CRYPTO_KEY_INVALID")
        mldsa_pk, ed_pk = pk_raw[:1312], pk_raw[1312:]
        if not ed25519_pubkey_valid(ed_pk):
            return (False, "CRYPTO_KEY_INVALID")
        if len(sig_raw) != 2484:
            return (False, "CRYPTO_SIGNATURE_INVALID")
        mldsa_sig, ed_sig = sig_raw[:2420], sig_raw[2420:]
        m_prime = sshsig_composite_preimage_from_sha512("git", payload_sha512_64b)
        ok_pq = mldsa_verify("ml-dsa-44", mldsa_pk, m_prime, mldsa_sig, b"COMPSIG-MLDSA44-Ed25519-SHA512")
        ok_ed = ed25519_verify_strict(ed_pk, m_prime, ed_sig)
        return (True, None) if (ok_pq and ok_ed) else (False, "CRYPTO_SIGNATURE_INVALID")

    if alg == "ssh-ed25519":
        if not ed25519_pubkey_valid(pk_raw):
            return (False, "CRYPTO_KEY_INVALID")
        if len(sig_raw) != 64:
            return (False, "CRYPTO_SIGNATURE_INVALID")
        m_sshsig = sshsig_ed25519_preimage_from_sha512("git", payload_sha512_64b)
        return (True, None) if ed25519_verify_strict(pk_raw, m_sshsig, sig_raw) else (False, "CRYPTO_SIGNATURE_INVALID")

    return (False, "CRYPTO_SIGNATURE_INVALID")


def verify_encoded_git_sshsig_sha512(
    alg: str,
    pk_str: str,
    sig_str: str,
    payload_sha512_64b: bytes,
    encoding: str = "base64url",
    namespace: str = "git",
) -> tuple[bool, str | None]:
    """Decode strict base64url or lowercase hex key/sig and verify Git SSHSIG over 64-byte SHA-512(M_git)."""
    if not isinstance(encoding, str) or encoding not in VALID_ENCODINGS:
        return (False, "CRYPTO_KEY_INVALID")
    if not isinstance(namespace, str) or namespace != "git":
        return (False, "CRYPTO_SIGNATURE_INVALID")
    dec = b64url_decode_strict if encoding == "base64url" else hex_decode_strict
    pk_raw = dec(pk_str)
    if pk_raw is None:
        return (False, "CRYPTO_KEY_INVALID")
    sig_raw = dec(sig_str)
    if sig_raw is None:
        return (False, "CRYPTO_SIGNATURE_INVALID")
    return verify_git_sshsig_sha512_bytes(alg, pk_raw, sig_raw, payload_sha512_64b, namespace=namespace)


def verify_git_object_sshsig(
    raw_object: bytes,
    kind: str,
    expected_alg: str | None = None,
    expected_pk_raw: bytes | None = None,
) -> tuple[bool, str | None, dict[str, Any]]:
    """End-to-end Core-native armored Git commit/tag SSHSIG parser & verifier (DEC-16, DEC-30, HIGH-1).

    HIGH-1 (C1A-H1): expected_pk_raw MUST be a non-empty bytes/bytearray pinned public key;
    never defaults to the self-embedded SSHSIG key.
    """
    if not isinstance(expected_pk_raw, (bytes, bytearray)) or len(expected_pk_raw) == 0:
        return (False, "CRYPTO_KEY_INVALID", {"reason": "anchor_pubkey_missing"})
    expected_pk_bytes = bytes(expected_pk_raw)
    extracted = extract_git_armored_sshsig(raw_object, kind)
    if extracted is None:
        return (False, "CRYPTO_SIGNATURE_INVALID", {"reason": "git_sshsig_armor_invalid"})
    m_git, armor_text = extracted
    parsed = parse_sshsig_armor(armor_text)
    if parsed is None:
        return (False, "CRYPTO_SIGNATURE_INVALID", {"reason": "git_sshsig_blob_invalid"})
    if parsed["namespace"] != "git":
        return (False, "CRYPTO_SIGNATURE_INVALID", {"reason": "domain_context_mismatch", "namespace": parsed["namespace"]})
    if parsed["reserved"] != b"" or parsed["hash_algorithm"] != "sha512":
        return (False, "CRYPTO_SIGNATURE_INVALID", {"reason": "git_sshsig_blob_invalid"})
    alg = parsed["alg"]
    if parsed.get("unsupported"):
        return (False, "CRYPTO_ALG_UNSUPPORTED", {"alg": alg})
    if expected_alg is not None and alg != expected_alg:
        return (False, "CRYPTO_KEY_INVALID", {"alg": alg, "reason": "anchor_alg_mismatch"})
    pk_raw = parsed["pubkey_raw"]
    sig_raw = parsed["sig_raw"]
    if not hmac.compare_digest(pk_raw, expected_pk_bytes):
        return (False, "CRYPTO_KEY_INVALID", {"alg": alg, "reason": "anchor_pubkey_mismatch"})
    payload_sha512 = hashlib.sha512(m_git).digest()
    ok, err = verify_git_sshsig_sha512_bytes(alg, pk_raw, sig_raw, payload_sha512, namespace="git")
    meta = {
        "alg": alg,
        "payload_sha512_hex": payload_sha512.hex(),
        "unsigned_len": len(m_git),
        "pubkey_raw": pk_raw,
        "sig_raw": sig_raw,
    }
    return (ok, err, meta)


def verify_signature_bytes(
    alg: str,
    pk_raw: bytes,
    sig_raw: bytes,
    digest: bytes,
    domain_prefix: str = "seallink-v1",
) -> tuple[bool, str | None]:
    """Verify a raw public key and signature over signing digest (DEC-28).

    - All 7 Core pq_category >= 1 algorithms require exact 64-byte signing_digest_512 = H_tag512(type, JCS(body)).
    - All 5 transitional pq_category == 0 (legacy-ecc-v1) algorithms require exact 32-byte digest_32B = H_tag(type, JCS(body)).
    Wrong digest length refuses 'CRYPTO_DIGEST_MISMATCH'.
    Returns (ok, error_code) where error_code is None on success or
    'CRYPTO_KEY_INVALID' / 'CRYPTO_SIGNATURE_INVALID' / 'CRYPTO_DIGEST_MISMATCH' / 'CRYPTO_ALG_UNSUPPORTED'.
    """
    if alg in PQ_SIGNATURE_ALGS:
        expected_digest_len = 64
    elif alg in CLASSICAL_SIGNATURE_ALGS:
        expected_digest_len = 32
    else:
        return (False, "CRYPTO_ALG_UNSUPPORTED")
    if not isinstance(digest, (bytes, bytearray)) or len(digest) != expected_digest_len:
        return (False, "CRYPTO_DIGEST_MISMATCH")
    if not isinstance(domain_prefix, str) or domain_prefix not in VALID_DOMAIN_PREFIXES:
        return (False, "CRYPTO_SIGNATURE_INVALID")
    if not isinstance(pk_raw, (bytes, bytearray)):
        return (False, "CRYPTO_KEY_INVALID")
    if not isinstance(sig_raw, (bytes, bytearray)):
        return (False, "CRYPTO_SIGNATURE_INVALID")
    pk_raw = bytes(pk_raw)
    sig_raw = bytes(sig_raw)
    digest_bytes = bytes(digest)

    if alg in ("ml-dsa-44", "ml-dsa-65", "ml-dsa-87"):
        if len(pk_raw) != MLDSA_PARAMS[alg]["pk_len"]:
            return (False, "CRYPTO_KEY_INVALID")
        if len(sig_raw) != MLDSA_PARAMS[alg]["sig_len"]:
            return (False, "CRYPTO_SIGNATURE_INVALID")
        ctx = f"{domain_prefix}:{alg}".encode("ascii")
        return (True, None) if mldsa_verify(alg, pk_raw, digest_bytes, sig_raw, ctx) else (False, "CRYPTO_SIGNATURE_INVALID")

    if alg in ("slh-dsa-sha2-128s", "slh-dsa-sha2-192s"):
        if len(pk_raw) != SLHDSA_PARAMS[alg]["pk_len"]:
            return (False, "CRYPTO_KEY_INVALID")
        if len(sig_raw) != SLHDSA_PARAMS[alg]["sig_len"]:
            return (False, "CRYPTO_SIGNATURE_INVALID")
        ctx = f"{domain_prefix}:{alg}".encode("ascii")
        return (True, None) if slhdsa_verify(alg, pk_raw, digest_bytes, sig_raw, ctx) else (False, "CRYPTO_SIGNATURE_INVALID")

    if alg == "p256+ml-dsa-65":
        if len(pk_raw) != 1985:
            return (False, "CRYPTO_KEY_INVALID")
        p256_pk, mldsa_pk = pk_raw[:33], pk_raw[33:]
        if p256_decompress(p256_pk) is None:
            return (False, "CRYPTO_KEY_INVALID")
        if len(sig_raw) != 3373:
            return (False, "CRYPTO_SIGNATURE_INVALID")
        p256_sig, mldsa_sig = sig_raw[:64], sig_raw[64:]
        ctx = f"{domain_prefix}:p256+ml-dsa-65".encode("ascii")
        # DEC-28: P-256 low-S verifies SHA256(ctx || signing_digest_512) (90B for seallink-v1, 89B for curator-v2),
        # and ML-DSA-65 verifies 64B signing_digest_512 with ctx.
        p256_digest = hashlib.sha256(ctx + digest_bytes).digest()
        ok_p256 = p256_verify_prehash(p256_pk, p256_digest, p256_sig)
        ok_pq = mldsa_verify("ml-dsa-65", mldsa_pk, digest_bytes, mldsa_sig, ctx)
        return (True, None) if (ok_p256 and ok_pq) else (False, "CRYPTO_SIGNATURE_INVALID")

    if alg == "ssh-mldsa44-ed25519":
        if len(pk_raw) != 1344:
            return (False, "CRYPTO_KEY_INVALID")
        mldsa_pk, ed_pk = pk_raw[:1312], pk_raw[1312:]
        if not ed25519_pubkey_valid(ed_pk):
            return (False, "CRYPTO_KEY_INVALID")
        if len(sig_raw) != 2484:
            return (False, "CRYPTO_SIGNATURE_INVALID")
        mldsa_sig, ed_sig = sig_raw[:2420], sig_raw[2420:]
        # DEC-28: non-Git SSHSIG composite embeds payload_sha512_64B = SHA512(signing_digest_512) inside M_sshsig.
        m_prime = sshsig_composite_preimage(domain_prefix, digest_bytes)
        ok_pq = mldsa_verify("ml-dsa-44", mldsa_pk, m_prime, mldsa_sig, b"COMPSIG-MLDSA44-Ed25519-SHA512")
        ok_ed = ed25519_verify_strict(ed_pk, m_prime, ed_sig)
        return (True, None) if (ok_pq and ok_ed) else (False, "CRYPTO_SIGNATURE_INVALID")

    if alg == "p256":
        if p256_decompress(pk_raw) is None:
            return (False, "CRYPTO_KEY_INVALID")
        if len(sig_raw) != 64:
            return (False, "CRYPTO_SIGNATURE_INVALID")
        return (True, None) if p256_verify_prehash(pk_raw, digest_bytes, sig_raw) else (False, "CRYPTO_SIGNATURE_INVALID")

    if alg == "ed25519":
        if not ed25519_pubkey_valid(pk_raw):
            return (False, "CRYPTO_KEY_INVALID")
        if len(sig_raw) != 64:
            return (False, "CRYPTO_SIGNATURE_INVALID")
        return (True, None) if ed25519_verify_strict(pk_raw, digest_bytes, sig_raw) else (False, "CRYPTO_SIGNATURE_INVALID")

    if alg == "ssh-ed25519":
        if not ed25519_pubkey_valid(pk_raw):
            return (False, "CRYPTO_KEY_INVALID")
        if len(sig_raw) != 64:
            return (False, "CRYPTO_SIGNATURE_INVALID")
        m_sshsig = sshsig_ed25519_preimage(domain_prefix, digest_bytes)
        return (True, None) if ed25519_verify_strict(pk_raw, m_sshsig, sig_raw) else (False, "CRYPTO_SIGNATURE_INVALID")

    if alg == "p384":
        if p384_decompress(pk_raw) is None:
            return (False, "CRYPTO_KEY_INVALID")
        if len(sig_raw) != 96:
            return (False, "CRYPTO_SIGNATURE_INVALID")
        digest_48b = hashlib.sha384(digest_bytes).digest()
        return (True, None) if p384_verify_prehash(pk_raw, digest_48b, sig_raw) else (False, "CRYPTO_SIGNATURE_INVALID")

    if alg == "rsa-pss-3072":
        if rsa_pss_3072_pubkey_n(pk_raw) is None:
            return (False, "CRYPTO_KEY_INVALID")
        if len(sig_raw) != RSA_PSS_3072_MOD_BYTES:
            return (False, "CRYPTO_SIGNATURE_INVALID")
        return (True, None) if rsa_pss_3072_verify(pk_raw, digest_bytes, sig_raw) else (False, "CRYPTO_SIGNATURE_INVALID")

    return (False, "CRYPTO_ALG_UNSUPPORTED")


def verify_encoded_signature(
    alg: str,
    pk_str: str,
    sig_str: str,
    digest: bytes,
    encoding: str = "base64url",
    domain_prefix: str = "seallink-v1",
) -> tuple[bool, str | None]:
    """Decode strict base64url or lowercase hex key/sig and verify cryptographically."""
    if not isinstance(encoding, str) or encoding not in VALID_ENCODINGS:
        return (False, "CRYPTO_KEY_INVALID")
    if not isinstance(domain_prefix, str) or domain_prefix not in VALID_DOMAIN_PREFIXES:
        return (False, "CRYPTO_SIGNATURE_INVALID")
    dec = b64url_decode_strict if encoding == "base64url" else hex_decode_strict
    pk_raw = dec(pk_str)
    if pk_raw is None:
        return (False, "CRYPTO_KEY_INVALID")
    sig_raw = dec(sig_str)
    if sig_raw is None:
        return (False, "CRYPTO_SIGNATURE_INVALID")
    return verify_signature_bytes(alg, pk_raw, sig_raw, digest, domain_prefix=domain_prefix)
