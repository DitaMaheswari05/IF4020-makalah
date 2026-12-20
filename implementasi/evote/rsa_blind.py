"""Tanda tangan RSA dengan full-domain hash dan tanda tangan buta Chaum."""

import hashlib
import math
import secrets
from dataclasses import dataclass

from .primes import generate_prime

PUBLIC_EXPONENT = 65537


@dataclass(frozen=True)
class RSAPublicKey:
    n: int
    e: int


@dataclass(frozen=True)
class RSAPrivateKey:
    public: RSAPublicKey
    d: int


def generate_keypair(bits: int = 2048) -> RSAPrivateKey:
    while True:
        p = generate_prime(bits // 2)
        q = generate_prime(bits // 2)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if math.gcd(PUBLIC_EXPONENT, phi) == 1:
            break
    n = p * q
    return RSAPrivateKey(RSAPublicKey(n, PUBLIC_EXPONENT), pow(PUBLIC_EXPONENT, -1, phi))


def fdh(message: bytes, n: int) -> int:
    """Full-domain hash: SHA-256 dalam mode pencacah, diperpanjang 128 bit
    melebihi panjang n lalu direduksi modulo n."""
    out_len = (n.bit_length() + 7) // 8 + 16
    buf = b""
    counter = 0
    while len(buf) < out_len:
        buf += hashlib.sha256(b"FDH" + counter.to_bytes(4, "big") + message).digest()
        counter += 1
    return int.from_bytes(buf[:out_len], "big") % n


def blind(message: bytes, pub: RSAPublicKey) -> tuple[int, int]:
    """Mengembalikan (m', r) dengan m' = H(m) * r^e mod n."""
    while True:
        r = secrets.randbelow(pub.n - 2) + 2
        if math.gcd(r, pub.n) == 1:
            break
    return fdh(message, pub.n) * pow(r, pub.e, pub.n) % pub.n, r


def sign_blinded(blinded: int, key: RSAPrivateKey) -> int:
    if not 0 < blinded < key.public.n:
        raise ValueError("pesan terbuta di luar rentang")
    return pow(blinded, key.d, key.public.n)


def unblind(blind_signature: int, r: int, pub: RSAPublicKey) -> int:
    return blind_signature * pow(r, -1, pub.n) % pub.n


def verify(message: bytes, signature: int, pub: RSAPublicKey) -> bool:
    return 0 < signature < pub.n and pow(signature, pub.e, pub.n) == fdh(message, pub.n)
