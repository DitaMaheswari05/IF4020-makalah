"""Contoh eksekusi: pemilihan kecil dengan 5 member dan 6 penggemar, termasuk percobaan serangan."""

import dataclasses
import secrets
import time

from evote import paillier, rsa_blind
from evote.system import Ballot, Fan, Rejected, VotingSystem, verify_election

MEMBERS = ["Member A", "Member B", "Member C", "Member D", "Member E"]


def attempt(label, action):
    try:
        action()
        print(f"  [DITERIMA] {label}")
    except Rejected as e:
        print(f"  [DITOLAK ] {label}: {e}")


def main():
    t0 = time.perf_counter()
    system = VotingSystem(MEMBERS, rsa_bits=2048, paillier_bits=2048)
    print(f"== Tahap persiapan: 7 kunci RSA-2048 + 1 kunci Paillier-2048 "
          f"({time.perf_counter() - t0:.1f} s)")

    # Kode voting diterbitkan bersama pembelian produk
    purchases = {
        "ayu":   [("Keanggotaan Official Fan Club", 1), ("Digital Photobook tanpa Video Call", 10)],
        "bima":  [("Tiket konser kategori 1", 240)],
        "citra": [("Digital Wallpaper", 4), ("Digital Wallpaper", 4)],
        "dani":  [("Tiket konser kategori 3", 75)],
        "eka":   [("Photocard Meet and Greet", 2), ("Tiket pertunjukan teater", 1)],
        "fajar": [("Merchandise teater", 1)],
    }
    fans = {name: Fan(name, system.params) for name in purchases}
    codes = {name: [(prod, w, system.issue_code(w)) for prod, w in items]
             for name, items in purchases.items()}

    print("\n== Tahap registrasi dan otorisasi")
    for name, items in codes.items():
        for prod, w, code in items:
            tokens = fans[name].redeem_code(system, code, w)
            print(f"  {name:6s} {code}  {prod:36s} w={w:3d} -> token {[t.k for t in tokens]}")

    print("\n  Percobaan serangan pada registrasi:")
    eka_code = codes["eka"][0][2]
    attempt(f"eka menukarkan ulang kode {eka_code}",
            lambda: fans["eka"].redeem_code(system, eka_code, 2))
    attempt("kode palsu 0123456789AB",
            lambda: fans["eka"].redeem_code(system, "0123456789AB", 10))
    greedy_code = system.issue_code(10)
    blinded, _ = rsa_blind.blind(secrets.token_bytes(32), system.params.signing_keys[100])
    attempt(f"meminta token pecahan 100 untuk kode {greedy_code} berbobot 10",
            lambda: system.redeem("penyerang", greedy_code, [(100, blinded)]))

    print("\n== Tahap pemungutan suara (satu surat suara per token)")
    plan = {
        "ayu":   ["Member A", "Member B"],
        "bima":  ["Member A", "Member C", "Member C", "Member D"],
        "citra": ["Member E", "Member E", "Member E", "Member E"],
        "dani":  ["Member B", "Member B", "Member D"],
        "eka":   ["Member C", "Member E"],
    }
    t_vote = []
    for name, choices in plan.items():
        fan = fans[name]
        for token, member in zip(list(fan.tokens), choices):
            t = time.perf_counter()
            idx = fan.vote(system, token, member)
            t_vote.append(time.perf_counter() - t)
            print(f"  {name:6s} token k={token.k:3d} serial={token.serial.hex()[:12]}... -> papan #{idx}")
    print(f"  rata-rata waktu membuat + memvalidasi satu surat suara: {sum(t_vote) / len(t_vote):.2f} s")

    print("\n  Percobaan serangan pada pemungutan suara:")
    replay = fans["ayu"].submitted[0]
    attempt("ayu mengirim ulang surat suara yang sama (replay)", lambda: system.submit(replay))
    attempt("ayu memakai ulang token untuk member lain",
            lambda: system.submit(fans["ayu"].make_ballot(
                rsa_token_of(replay), "Member E")))
    eka_ballot = fans["eka"].submitted[1]
    attempt("eka mengklaim token k=1 sebagai k=100",
            lambda: system.submit(dataclasses.replace(eka_ballot, k=100, serial=secrets.token_bytes(32))))
    fake = Ballot(secrets.token_bytes(32), 10, secrets.randbelow(system.params.signing_keys[10].n),
                  eka_ballot.ciphertexts, eka_ballot.proof)
    attempt("token palsu dengan tanda tangan acak", lambda: system.submit(fake))

    fajar = fans["fajar"]
    token = fajar.tokens[0]
    honest = fajar.make_ballot(token, "Member A")
    pub = system.params.paillier_key
    for label, value in [("1000 suara", 1000), ("-1000 suara (n - 1000)", pub.n - 1000)]:
        bad_ct = (paillier.encrypt(pub, value)[0],) + honest.ciphertexts[1:]
        attempt(f"fajar menyisipkan ciphertext {label}",
                lambda bad_ct=bad_ct: system.submit(dataclasses.replace(honest, ciphertexts=bad_ct)))
    idx = fajar.vote(system, token, "Member A")
    print(f"  fajar akhirnya memilih secara jujur -> papan #{idx}")

    print("\n== Yang terlihat oleh penyelenggara")
    print("  Log registrasi (akun, kode, bobot):")
    for account, code, w in system.redemption_log:
        print(f"    {account:9s} {code} {w:3d}")
    print("  Papan buletin (serial, pecahan):")
    for i, b in enumerate(system.board):
        print(f"    #{i:2d} {b.serial.hex()[:12]}... k={b.k}")

    print("\n== Tahap penghitungan")
    t = time.perf_counter()
    result = system.close_and_tally()
    print(f"  (agregasi + dekripsi {len(MEMBERS)} total: {time.perf_counter() - t:.2f} s)")
    for rank, e in enumerate(sorted(result, key=lambda e: -e.votes), 1):
        print(f"  {rank}. {e.member:9s} {e.votes:4d} suara")
    print(f"  Total: {sum(e.votes for e in result)} suara dari {len(system.board)} surat suara")

    attempt("eka mencoba menukarkan kode baru setelah periode berakhir",
            lambda: system.redeem("eka", system.issue_code(1), []))

    print("\n== Tahap verifikasi")
    for name, fan in fans.items():
        print(f"  {name:6s} menemukan seluruh surat suaranya di papan buletin: {fan.check_recorded(system.board)}")
    t = time.perf_counter()
    ok = verify_election(system.params, system.board, result)
    print(f"  Verifikasi universal hasil: {ok} ({time.perf_counter() - t:.1f} s)")
    tampered = [dataclasses.replace(result[0], votes=result[0].votes + 50)] + result[1:]
    print(f"  Verifikasi universal jika Member A ditambah 50 suara: "
          f"{verify_election(system.params, system.board, tampered)}")


def rsa_token_of(ballot: Ballot):
    from evote.system import Token
    return Token(ballot.serial, ballot.k, ballot.signature)


if __name__ == "__main__":
    main()
