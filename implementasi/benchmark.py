"""Evaluasi kinerja. Hasil ditulis ke hasil/benchmark.json dan dicetak sebagai tabel."""

import json
import platform
import random
import secrets
import statistics
import sys
import time

from evote import paillier, rsa_blind, zkp
from evote.denominations import decompose

KEY_SIZES = (1024, 2048)
MEMBER_COUNTS = (5, 12, 24, 51)
BALLOT_REPS = {1024: 5, 2048: 3}
TOKEN_REPS = 30
TALLY_SIZES = (1000, 10000)
TALLY_MEMBERS = 51


def timed(fn, reps):
    samples = []
    out = None
    for _ in range(reps):
        t = time.perf_counter()
        out = fn()
        samples.append(time.perf_counter() - t)
    return statistics.mean(samples), out


def int_bytes(x: int) -> int:
    return (x.bit_length() + 7) // 8


def proof_bytes(proof: zkp.BallotProof) -> int:
    total = int_bytes(proof.total.a) + int_bytes(proof.total.z)
    for e in proof.entries:
        total += sum(int_bytes(x) for x in (e.a0, e.a1, e.e0, e.e1, e.z0, e.z1))
    return total


def bench_keygen(bits):
    t_rsa, _ = timed(lambda: rsa_blind.generate_keypair(bits), 3)
    t_pai, key = timed(lambda: paillier.generate_keypair(bits), 3)
    return {"rsa_keygen_s": t_rsa, "paillier_keygen_s": t_pai}, key


def bench_token(bits):
    key = rsa_blind.generate_keypair(bits)
    pub = key.public
    blind_t, sign_t, finish_t = [], [], []
    for _ in range(TOKEN_REPS):
        serial = secrets.token_bytes(32)
        t = time.perf_counter(); m, r = rsa_blind.blind(serial, pub); blind_t.append(time.perf_counter() - t)
        t = time.perf_counter(); sb = rsa_blind.sign_blinded(m, key); sign_t.append(time.perf_counter() - t)
        t = time.perf_counter()
        s = rsa_blind.unblind(sb, r, pub)
        assert rsa_blind.verify(serial, s, pub)
        finish_t.append(time.perf_counter() - t)
    return {"blind_ms": 1e3 * statistics.mean(blind_t),
            "sign_ms": 1e3 * statistics.mean(sign_t),
            "unblind_verify_ms": 1e3 * statistics.mean(finish_t)}


def bench_ballot(key, members, reps):
    pub = key.public
    k, ctx = 20, b"bench"
    rows = {"encrypt_s": [], "prove_s": [], "verify_s": []}
    size = None
    for _ in range(reps):
        values = [0] * members
        values[random.randrange(members)] = k
        t = time.perf_counter()
        enc = [paillier.encrypt(pub, v) for v in values]
        rows["encrypt_s"].append(time.perf_counter() - t)
        cts = tuple(c for c, _ in enc)
        t = time.perf_counter()
        proof = zkp.prove_ballot(pub, cts, values, [r for _, r in enc], k, ctx)
        rows["prove_s"].append(time.perf_counter() - t)
        t = time.perf_counter()
        assert zkp.verify_ballot(pub, cts, k, proof, ctx)
        rows["verify_s"].append(time.perf_counter() - t)
        size = {"ciphertext_bytes": sum(int_bytes(c) for c in cts), "proof_bytes": proof_bytes(proof)}
    return {name: statistics.mean(v) for name, v in rows.items()} | size


def bench_tally(key, n_ballots, members):
    """Biaya penghitungan tidak bergantung pada keacakan ciphertext, jadi ciphertext dibuat
    dari kumpulan r^n yang dihitung di muka agar pembuatan 10^4 surat suara tidak memakan waktu
    berjam-jam. Setiap ciphertext tetap enkripsi Paillier yang sah."""
    pub = key.public
    pool = [pow(paillier.random_unit(pub.n), pub.n, pub.n2) for _ in range(64)]
    expected = [0] * members
    ballots = []
    for _ in range(n_ballots):
        j, k = random.randrange(members), random.choice((1, 2, 5, 10, 20, 50, 100))
        expected[j] += k
        ballots.append([paillier.g_pow(pub, k if i == j else 0) * random.choice(pool) % pub.n2
                        for i in range(members)])

    t = time.perf_counter()
    totals = [1] * members
    for b in ballots:
        for i, c in enumerate(b):
            totals[i] = totals[i] * c % pub.n2
    t_agg = time.perf_counter() - t

    t = time.perf_counter()
    votes = [paillier.decrypt(key, c) for c in totals]
    openings = [paillier.recover_randomness(key, c, m) for c, m in zip(totals, votes)]
    t_dec = time.perf_counter() - t
    assert votes == expected

    t = time.perf_counter()
    assert all(paillier.check_opening(pub, c, m, r) for c, m, r in zip(totals, votes, openings))
    t_check = time.perf_counter() - t
    return {"aggregate_s": t_agg, "decrypt_open_s": t_dec, "check_opening_s": t_check}


def main():
    results = {
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "processor": platform.processor(),
        },
        "tokens_per_weight": {w: len(decompose(w)) for w in (1, 2, 4, 5, 10, 15, 30, 40, 50, 75, 100, 240)},
        "by_key_size": {},
    }
    for bits in KEY_SIZES:
        print(f"== {bits} bit", flush=True)
        entry = {}
        entry["keygen"], key = bench_keygen(bits)
        print("  keygen", entry["keygen"], flush=True)
        entry["token"] = bench_token(bits)
        print("  token", entry["token"], flush=True)
        entry["ballot"] = {}
        for members in MEMBER_COUNTS:
            entry["ballot"][members] = bench_ballot(key, members, BALLOT_REPS[bits])
            print(f"  ballot l={members}", entry["ballot"][members], flush=True)
        if bits == 2048:
            entry["tally"] = {}
            for n in TALLY_SIZES:
                entry["tally"][n] = bench_tally(key, n, TALLY_MEMBERS)
                print(f"  tally N={n}", entry["tally"][n], flush=True)
        results["by_key_size"][bits] = entry

    with open("hasil/benchmark.json", "w") as f:
        json.dump(results, f, indent=2)
    print("disimpan ke hasil/benchmark.json")


if __name__ == "__main__":
    main()
