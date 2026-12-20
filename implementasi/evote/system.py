"""Entitas skema: Sistem (penyelenggara = otoritas registrasi = penghitung) dan Penggemar."""

import math
import secrets
from dataclasses import dataclass, field

from . import paillier, rsa_blind, zkp
from .denominations import DENOMINATIONS, decompose


class Rejected(Exception):
    """Permintaan ditolak oleh sistem; pesan berisi alasannya."""


@dataclass(frozen=True)
class Token:
    serial: bytes
    k: int
    signature: int


@dataclass(frozen=True)
class Ballot:
    serial: bytes
    k: int
    signature: int
    ciphertexts: tuple[int, ...]
    proof: zkp.BallotProof


@dataclass(frozen=True)
class PublicParameters:
    election_id: bytes
    members: tuple[str, ...]
    signing_keys: dict[int, rsa_blind.RSAPublicKey]
    paillier_key: paillier.PaillierPublicKey


@dataclass(frozen=True)
class TallyEntry:
    member: str
    votes: int
    randomness: int  # pembuka ciphertext agregat, untuk verifikasi publik


def ballot_context(params: PublicParameters, serial: bytes, k: int) -> bytes:
    """Mengikat bukti ZKP ke pemilihan dan token, sehingga bukti tidak dapat
    dipindahkan ke surat suara lain."""
    return params.election_id + b"|" + serial + b"|" + k.to_bytes(2, "big")


class VotingSystem:
    def __init__(self, members, rsa_bits=2048, paillier_bits=2048, election_id=b"SSK-26"):
        self._signing = {k: rsa_blind.generate_keypair(rsa_bits) for k in DENOMINATIONS}
        self._paillier = paillier.generate_keypair(paillier_bits)
        self.params = PublicParameters(
            election_id=election_id,
            members=tuple(members),
            signing_keys={k: key.public for k, key in self._signing.items()},
            paillier_key=self._paillier.public,
        )
        self._codes: dict[str, int] = {}
        self._redeemed: set[str] = set()
        self.redemption_log: list[tuple[str, str, int]] = []  # yang terlihat oleh penyelenggara
        self.board: list[Ballot] = []  # papan buletin publik
        self._spent: set[bytes] = set()
        self.closed = False

    # --- penerbitan kode (menyertai pembelian produk) ---
    def issue_code(self, weight: int) -> str:
        code = secrets.token_hex(6).upper()
        self._codes[code] = weight
        return code

    # --- registrasi dan otorisasi ---
    def redeem(self, account: str, code: str, blinded: list[tuple[int, int]]) -> list[int]:
        if self.closed:
            raise Rejected("periode pemungutan suara sudah berakhir")
        if code not in self._codes:
            raise Rejected("kode voting tidak dikenal")
        if code in self._redeemed:
            raise Rejected("kode voting sudah pernah ditukarkan")
        weight = self._codes[code]
        if sorted(k for k, _ in blinded) != sorted(decompose(weight)):
            raise Rejected("pecahan token tidak sesuai dengan bobot kode")
        for k, m in blinded:
            if not 0 < m < self.params.signing_keys[k].n:
                raise Rejected("pesan terbuta tidak valid")

        signatures = [rsa_blind.sign_blinded(m, self._signing[k]) for k, m in blinded]
        self._redeemed.add(code)
        self.redemption_log.append((account, code, weight))
        return signatures

    # --- validasi surat suara ---
    def submit(self, ballot: Ballot) -> int:
        p = self.params
        if self.closed:
            raise Rejected("periode pemungutan suara sudah berakhir")
        if ballot.serial in self._spent:
            raise Rejected("token sudah pernah dipakai")
        reason = check_ballot(p, ballot)
        if reason:
            raise Rejected(reason)
        self._spent.add(ballot.serial)
        self.board.append(ballot)
        return len(self.board) - 1

    # --- penghitungan ---
    def close_and_tally(self) -> list[TallyEntry]:
        self.closed = True
        result = []
        for member, c in zip(self.params.members, aggregate(self.params, self.board)):
            votes = paillier.decrypt(self._paillier, c)
            result.append(TallyEntry(member, votes, paillier.recover_randomness(self._paillier, c, votes)))
        return result


def check_ballot(params: PublicParameters, ballot: Ballot) -> str | None:
    """Pemeriksaan yang dapat dilakukan siapa pun; mengembalikan alasan penolakan atau None.
    Urutan dari yang termurah: tanda tangan dulu, ZKP terakhir."""
    pub = params.paillier_key
    if ballot.k not in params.signing_keys:
        return "pecahan token tidak dikenal"
    if not rsa_blind.verify(ballot.serial, ballot.signature, params.signing_keys[ballot.k]):
        return "tanda tangan token tidak valid"
    if len(ballot.ciphertexts) != len(params.members) or any(
        not (0 < c < pub.n2 and math.gcd(c, pub.n) == 1) for c in ballot.ciphertexts
    ):
        return "format surat suara tidak valid"
    if not zkp.verify_ballot(pub, ballot.ciphertexts, ballot.k, ballot.proof,
                             ballot_context(params, ballot.serial, ballot.k)):
        return "bukti validitas surat suara tidak valid"
    return None


def aggregate(params: PublicParameters, board: list[Ballot]) -> list[int]:
    n2 = params.paillier_key.n2
    totals = [1] * len(params.members)
    for ballot in board:
        for j, c in enumerate(ballot.ciphertexts):
            totals[j] = totals[j] * c % n2
    return totals


def verify_election(params: PublicParameters, board: list[Ballot], result: list[TallyEntry]) -> bool:
    """Verifikasi universal: periksa ulang setiap surat suara di papan buletin,
    keunikan token, lalu cocokkan hasil dengan ciphertext agregat."""
    serials = [b.serial for b in board]
    if len(set(serials)) != len(serials):
        return False
    if any(check_ballot(params, b) for b in board):
        return False
    if [e.member for e in result] != list(params.members):
        return False
    return all(
        paillier.check_opening(params.paillier_key, c, e.votes, e.randomness)
        for c, e in zip(aggregate(params, board), result)
    )


@dataclass
class Fan:
    account: str
    params: PublicParameters
    tokens: list[Token] = field(default_factory=list)
    submitted: list[Ballot] = field(default_factory=list)

    def redeem_code(self, system: VotingSystem, code: str, weight: int) -> list[Token]:
        requests = []
        for k in decompose(weight):
            serial = secrets.token_bytes(32)
            blinded, r = rsa_blind.blind(serial, self.params.signing_keys[k])
            requests.append((k, serial, blinded, r))

        signatures = system.redeem(self.account, code, [(k, m) for k, _, m, _ in requests])

        new_tokens = []
        for (k, serial, _, r), s_blind in zip(requests, signatures):
            pub = self.params.signing_keys[k]
            s = rsa_blind.unblind(s_blind, r, pub)
            if not rsa_blind.verify(serial, s, pub):
                raise RuntimeError("sistem mengembalikan tanda tangan yang tidak valid")
            new_tokens.append(Token(serial, k, s))
        self.tokens += new_tokens
        return new_tokens

    def make_ballot(self, token: Token, member: str) -> Ballot:
        pub = self.params.paillier_key
        values = [token.k if m == member else 0 for m in self.params.members]
        if sum(values) != token.k:
            raise ValueError(f"member tidak dikenal: {member}")
        encrypted = [paillier.encrypt(pub, v) for v in values]
        ciphertexts = tuple(c for c, _ in encrypted)
        randomness = [r for _, r in encrypted]
        proof = zkp.prove_ballot(pub, ciphertexts, values, randomness, token.k,
                                 ballot_context(self.params, token.serial, token.k))
        return Ballot(token.serial, token.k, token.signature, ciphertexts, proof)

    def vote(self, system: VotingSystem, token: Token, member: str) -> int:
        ballot = self.make_ballot(token, member)
        index = system.submit(ballot)
        self.tokens.remove(token)
        self.submitted.append(ballot)
        return index

    def check_recorded(self, board: list[Ballot]) -> bool:
        """Verifikasi individual: surat suara milik penggemar ada di papan buletin apa adanya."""
        return all(b in board for b in self.submitted)
