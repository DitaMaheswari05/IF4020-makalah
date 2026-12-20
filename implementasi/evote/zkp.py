"""Bukti tanpa pengetahuan non-interaktif (Fiat-Shamir) untuk validitas surat suara Paillier.

Dasar: c mengenkripsi v jika dan hanya jika u = c * g^{-v} mod n^2 adalah pangkat ke-n.
- Bukti pangkat ke-n  (protokol Sigma Damgard-Jurik)
- Bukti OR: c mengenkripsi 0 ATAU k  (komposisi Cramer-Damgard-Schoenmakers)
- Bukti surat suara: setiap entri 0 atau k, dan jumlah seluruh entri = k
"""

import hashlib
import math
from dataclasses import dataclass
import secrets

from .paillier import PaillierPublicKey, g_pow, random_unit

CHALLENGE_BITS = 256
_CHALLENGE_MOD = 1 << CHALLENGE_BITS


def _challenge(*parts) -> int:
    h = hashlib.sha256()
    for part in parts:
        if isinstance(part, int):
            data = part.to_bytes((part.bit_length() + 8) // 8, "big", signed=True)
        elif isinstance(part, str):
            data = part.encode()
        else:
            data = bytes(part)
        h.update(len(data).to_bytes(4, "big") + data)
    return int.from_bytes(h.digest(), "big")


def _in_group(pub: PaillierPublicKey, x: int) -> bool:
    return 0 < x < pub.n2 and math.gcd(x, pub.n) == 1


@dataclass(frozen=True)
class NthPowerProof:
    a: int
    z: int


@dataclass(frozen=True)
class OrProof:
    a0: int
    a1: int
    e0: int
    e1: int
    z0: int
    z1: int


@dataclass(frozen=True)
class BallotProof:
    entries: tuple[OrProof, ...]
    total: NthPowerProof


def prove_nth_power(pub: PaillierPublicKey, u: int, rho: int, context: bytes) -> NthPowerProof:
    n, n2 = pub.n, pub.n2
    s = random_unit(n)
    a = pow(s, n, n2)
    e = _challenge(b"nth", context, n, u, a)
    return NthPowerProof(a, s * pow(rho, e, n) % n)


def verify_nth_power(pub: PaillierPublicKey, u: int, proof: NthPowerProof, context: bytes) -> bool:
    n, n2 = pub.n, pub.n2
    if not (_in_group(pub, proof.a) and 0 < proof.z < n):
        return False
    e = _challenge(b"nth", context, n, u, proof.a)
    return pow(proof.z, n, n2) == proof.a * pow(u, e, n2) % n2


def prove_zero_or_k(pub: PaillierPublicKey, c: int, v: int, r: int, k: int, context: bytes) -> OrProof:
    if v not in (0, k):
        raise ValueError("nilai harus 0 atau k")
    n, n2 = pub.n, pub.n2
    u = (c, c * g_pow(pub, -k) % n2)
    real = 0 if v == 0 else 1
    sim = 1 - real

    e = [0, 0]
    z = [0, 0]
    a = [0, 0]
    # cabang palsu: pilih e dan z dulu, lalu hitung a yang cocok
    e[sim] = secrets.randbits(CHALLENGE_BITS)
    z[sim] = random_unit(n)
    a[sim] = pow(z[sim], n, n2) * pow(pow(u[sim], e[sim], n2), -1, n2) % n2
    # cabang asli: protokol Sigma biasa dengan saksi r
    s = random_unit(n)
    a[real] = pow(s, n, n2)

    challenge = _challenge(b"or", context, n, c, k, a[0], a[1])
    e[real] = (challenge - e[sim]) % _CHALLENGE_MOD
    z[real] = s * pow(r, e[real], n) % n
    return OrProof(a[0], a[1], e[0], e[1], z[0], z[1])


def verify_zero_or_k(pub: PaillierPublicKey, c: int, k: int, proof: OrProof, context: bytes) -> bool:
    n, n2 = pub.n, pub.n2
    if not (_in_group(pub, proof.a0) and _in_group(pub, proof.a1)):
        return False
    if not (0 < proof.z0 < n and 0 < proof.z1 < n):
        return False
    challenge = _challenge(b"or", context, n, c, k, proof.a0, proof.a1)
    if (proof.e0 + proof.e1) % _CHALLENGE_MOD != challenge:
        return False
    u0, u1 = c, c * g_pow(pub, -k) % n2
    return (pow(proof.z0, n, n2) == proof.a0 * pow(u0, proof.e0, n2) % n2
            and pow(proof.z1, n, n2) == proof.a1 * pow(u1, proof.e1, n2) % n2)


def prove_ballot(pub: PaillierPublicKey, ciphertexts, values, randomness, k: int, context: bytes) -> BallotProof:
    entries = tuple(
        prove_zero_or_k(pub, c, v, r, k, context + j.to_bytes(2, "big"))
        for j, (c, v, r) in enumerate(zip(ciphertexts, values, randomness))
    )
    total_c = math.prod(ciphertexts) % pub.n2
    total_r = math.prod(randomness) % pub.n
    u = total_c * g_pow(pub, -k) % pub.n2
    return BallotProof(entries, prove_nth_power(pub, u, total_r, context))


def verify_ballot(pub: PaillierPublicKey, ciphertexts, k: int, proof: BallotProof, context: bytes) -> bool:
    if len(proof.entries) != len(ciphertexts):
        return False
    for j, (c, entry) in enumerate(zip(ciphertexts, proof.entries)):
        if not verify_zero_or_k(pub, c, k, entry, context + j.to_bytes(2, "big")):
            return False
    total_c = math.prod(ciphertexts) % pub.n2
    u = total_c * g_pow(pub, -k) % pub.n2
    return verify_nth_power(pub, u, proof.total, context)
