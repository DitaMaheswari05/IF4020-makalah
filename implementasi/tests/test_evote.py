import dataclasses
import secrets
import unittest

from evote import paillier, rsa_blind, zkp
from evote.denominations import decompose
from evote.system import Fan, Rejected, VotingSystem, verify_election

BITS = 512
SSK_WEIGHTS = [1, 2, 4, 5, 10, 15, 30, 40, 50, 75, 100, 240]


class TestDenominations(unittest.TestCase):
    def test_all_ssk_weights(self):
        for w in SSK_WEIGHTS:
            tokens = decompose(w)
            self.assertEqual(sum(tokens), w)
            self.assertLessEqual(len(tokens), 4)
        self.assertEqual(decompose(240), [100, 100, 20, 20])


class TestPrimitives(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rsa = rsa_blind.generate_keypair(BITS)
        cls.pai = paillier.generate_keypair(BITS)

    def test_blind_signature(self):
        pub = self.rsa.public
        blinded, r = rsa_blind.blind(b"token", pub)
        self.assertNotEqual(blinded, rsa_blind.fdh(b"token", pub.n))
        s = rsa_blind.unblind(rsa_blind.sign_blinded(blinded, self.rsa), r, pub)
        self.assertTrue(rsa_blind.verify(b"token", s, pub))
        self.assertFalse(rsa_blind.verify(b"token lain", s, pub))

    def test_paillier_homomorphism_and_opening(self):
        pub = self.pai.public
        c1, _ = paillier.encrypt(pub, 7)
        c2, _ = paillier.encrypt(pub, 35)
        c = paillier.add(pub, c1, c2)
        self.assertEqual(paillier.decrypt(self.pai, c), 42)
        r = paillier.recover_randomness(self.pai, c, 42)
        self.assertTrue(paillier.check_opening(pub, c, 42, r))
        self.assertFalse(paillier.check_opening(pub, c, 43, r))

    def test_ballot_proof(self):
        pub, k, ctx = self.pai.public, 5, b"ctx"
        values = [0, 5, 0]
        enc = [paillier.encrypt(pub, v) for v in values]
        cts = tuple(c for c, _ in enc)
        proof = zkp.prove_ballot(pub, cts, values, [r for _, r in enc], k, ctx)
        self.assertTrue(zkp.verify_ballot(pub, cts, k, proof, ctx))
        self.assertFalse(zkp.verify_ballot(pub, cts, 10, proof, ctx))      # klaim bobot lain
        self.assertFalse(zkp.verify_ballot(pub, cts, k, proof, b"other"))  # bukti dipindahkan
        bad = (paillier.encrypt(pub, 1000)[0],) + cts[1:]
        self.assertFalse(zkp.verify_ballot(pub, bad, k, proof, ctx))      # ciphertext ditukar


class TestSystem(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.system = VotingSystem(["A", "B", "C"], rsa_bits=BITS, paillier_bits=BITS)

    def test_end_to_end_and_rejections(self):
        s = self.system
        fan = Fan("fan1", s.params)
        code = s.issue_code(75)
        tokens = fan.redeem_code(s, code, 75)
        self.assertEqual(sorted(t.k for t in tokens), [5, 20, 50])
        with self.assertRaisesRegex(Rejected, "sudah pernah ditukarkan"):
            fan.redeem_code(s, code, 75)
        with self.assertRaisesRegex(Rejected, "tidak dikenal"):
            fan.redeem_code(s, "PALSU", 10)

        t50, t20, t5 = sorted(tokens, key=lambda t: -t.k)
        fan.vote(s, t50, "A")
        fan.vote(s, t20, "B")
        ballot = fan.make_ballot(t5, "A")
        s.submit(ballot)
        with self.assertRaisesRegex(Rejected, "sudah pernah dipakai"):
            s.submit(fan.make_ballot(t5, "C"))
        with self.assertRaisesRegex(Rejected, "tanda tangan"):
            s.submit(dataclasses.replace(ballot, k=100, serial=secrets.token_bytes(32)))

        self.assertTrue(fan.check_recorded(s.board))
        result = s.close_and_tally()
        self.assertEqual([e.votes for e in result], [55, 20, 0])
        self.assertTrue(verify_election(s.params, s.board, result))
        forged = [dataclasses.replace(result[0], votes=56)] + result[1:]
        self.assertFalse(verify_election(s.params, s.board, forged))


if __name__ == "__main__":
    unittest.main()
