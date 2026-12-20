"""Kriptosistem Paillier dengan g = n + 1."""

import math
import secrets
from dataclasses import dataclass

from .primes import generate_prime


@dataclass(frozen=True)
class PaillierPublicKey:
    n: int

    @property
    def n2(self) -> int:
        return self.n * self.n


@dataclass(frozen=True)
class PaillierPrivateKey:
    public: PaillierPublicKey
    lam: int
    mu: int
    phi: int


def generate_keypair(bits: int = 2048) -> PaillierPrivateKey:
    while True:
        p = generate_prime(bits // 2)
        q = generate_prime(bits // 2)
        if p != q and math.gcd(p * q, (p - 1) * (q - 1)) == 1:
            break
    n = p * q
    lam = math.lcm(p - 1, q - 1)
    return PaillierPrivateKey(PaillierPublicKey(n), lam, pow(lam, -1, n), (p - 1) * (q - 1))


def random_unit(n: int) -> int:
    while True:
        r = secrets.randbelow(n)
        if r > 0 and math.gcd(r, n) == 1:
            return r


def g_pow(pub: PaillierPublicKey, m: int) -> int:
    """g^m mod n^2. Untuk g = n + 1, (1 + n)^m = 1 + mn (mod n^2)."""
    return (1 + (m % pub.n) * pub.n) % pub.n2


def encrypt(pub: PaillierPublicKey, m: int, r: int | None = None) -> tuple[int, int]:
    """Mengembalikan (c, r) dengan c = g^m * r^n mod n^2."""
    if r is None:
        r = random_unit(pub.n)
    return g_pow(pub, m) * pow(r, pub.n, pub.n2) % pub.n2, r


def decrypt(key: PaillierPrivateKey, c: int) -> int:
    pub = key.public
    return (pow(c, key.lam, pub.n2) - 1) // pub.n * key.mu % pub.n


def add(pub: PaillierPublicKey, *ciphertexts: int) -> int:
    """Perkalian ciphertext = penjumlahan plaintext."""
    acc = 1
    for c in ciphertexts:
        acc = acc * c % pub.n2
    return acc


def recover_randomness(key: PaillierPrivateKey, c: int, m: int) -> int:
    """Memulihkan r dari c = g^m r^n. Dengan (m, r), siapa pun dapat memeriksa
    bahwa c memang mengenkripsi m tanpa memegang kunci privat."""
    pub = key.public
    rn = c * g_pow(pub, -m) % pub.n2
    return pow(rn % pub.n, pow(pub.n, -1, key.phi), pub.n)


def check_opening(pub: PaillierPublicKey, c: int, m: int, r: int) -> bool:
    return encrypt(pub, m, r)[0] == c
