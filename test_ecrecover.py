"""Test cases for the claim path, plus checks that the ECDSA path is unchanged.

Run: python3 -m unittest -v   (from this folder)
"""

import unittest

from crypto import address_of, ecdsa_sign
from model import (
    DEFAULT_ACCOUNT, EMPTY, KEY_SLOT, KEYED_INDICATOR, LEANSPHINCS_VERIFIER, SECP256K1_VERIFIER,
    Frame, OutOfGas, State, Tx, addr, claim_digest, ecrecover, encode_input, key_row_words,
    make_keyed, proof_frame, vouch_key,
)

H = b"\x33" * 32
A = addr(0x1111111111111111111111111111111111111111)
B = addr(0x5555555555555555555555555555555555555555)
WALLET = addr(0x2222222222222222222222222222222222222222)
S_VERIFIER = addr(0x4444444444444444444444444444444444444444)
PK40 = b"\xab" * 40      # leanSPHINCS public key, 40 bytes as in PR #12932
PK36 = b"\xab" * 36      # the 36-byte key on master, used only as a non-matching key
PROGRAM = b"\xcd" * 32   # a STARK program identifier
KEY64 = b"\xcd" * 64

R_A = int.from_bytes(A, "big")
R_B = int.from_bytes(B, "big")
INPUT_A = encode_input(H, 27, R_A, 0)


def call(state, tx, data, gas=100_000):
    """Calls the precompile the way a caller would, restoring the warm sets on a halt."""
    snap = (set(state.accessed_addresses), set(state.accessed_storage_keys))
    try:
        return ecrecover(state, tx, data, gas)
    except OutOfGas:
        state.accessed_addresses, state.accessed_storage_keys = snap
        raise


def tx_with(*frames, frame_tx=True):
    return Tx(is_frame_tx=frame_tx, frames=list(frames))


def claim_for(verifier, key, h=H, v=27, r=R_A, s=0, m=32):
    return proof_frame(verifier, key, claim_digest(h, v, r, s)[:m])


class ClaimPath(unittest.TestCase):
    def setUp(self):
        self.st = State()
        make_keyed(self.st, A, LEANSPHINCS_VERIFIER, PK40)

    def test_leansphincs_40_byte_msg(self):
        out, gas = call(self.st, tx_with(claim_for(LEANSPHINCS_VERIFIER, PK40, m=40)), INPUT_A)
        self.assertEqual(out, A.rjust(32, b"\x00"))
        self.assertEqual(gas, 2800 + 3100 + 2 * 2100)  # 10,100

    def test_leansphincs_32_byte_claim_does_not_match_40_byte_key_claim(self):
        # Only the claim the proof frame actually carries counts.
        out, gas = call(self.st, tx_with(claim_for(LEANSPHINCS_VERIFIER, PK36, m=40)), INPUT_A)
        self.assertEqual((out, gas), (EMPTY, 10_100))

    def test_proof_frame_with_null_target_is_tx_sender(self):
        # EIP-8141: a frame with no target resolves to tx.sender.
        make_keyed(self.st, A, S_VERIFIER, PROGRAM)
        f = claim_for(S_VERIFIER, PROGRAM)
        f.target = None
        tx = Tx(is_frame_tx=True, frames=[f], sender=S_VERIFIER)
        self.assertEqual(call(self.st, tx, INPUT_A), (A.rjust(32, b"\x00"), 10_100))

    def test_claim_for_v28_digest_does_not_match(self):
        out, gas = call(self.st, tx_with(claim_for(LEANSPHINCS_VERIFIER, PK40, v=28, m=40)), INPUT_A)
        self.assertEqual(out, EMPTY)
        self.assertEqual(gas, 10_100)

    def test_no_claim(self):
        out, gas = call(self.st, tx_with(), INPUT_A)
        self.assertEqual((out, gas), (EMPTY, 10_100))

    def test_claim_for_other_hash(self):
        out, gas = call(self.st, tx_with(claim_for(LEANSPHINCS_VERIFIER, PK40, h=b"\x34" * 32, m=40)), INPUT_A)
        self.assertEqual((out, gas), (EMPTY, 10_100))

    def test_claim_binds_the_account(self):
        # B is keyed with the same key. A claim over A's input does not open B.
        make_keyed(self.st, B, LEANSPHINCS_VERIFIER, PK40)
        tx = tx_with(claim_for(LEANSPHINCS_VERIFIER, PK40, m=40))
        out, gas = call(self.st, tx, encode_input(H, 27, R_B, 0))
        self.assertEqual((out, gas), (EMPTY, 10_100))

    def test_account_warm_slots_cold(self):
        self.st.accessed_addresses.add(A)
        out, gas = call(self.st, tx_with(claim_for(LEANSPHINCS_VERIFIER, PK40, m=40)), INPUT_A)
        self.assertEqual(out, A.rjust(32, b"\x00"))
        self.assertEqual(gas, 2800 + 200 + 2 * 2100)  # 7,200

    def test_all_warm_like_tx_sender_after_verify(self):
        # The VERIFY frame of a keyed tx.sender has already read A and both key slots.
        self.st.accessed_addresses.add(A)
        self.st.accessed_storage_keys |= {(A, KEY_SLOT), (A, KEY_SLOT + 1)}
        out, gas = call(self.st, tx_with(claim_for(LEANSPHINCS_VERIFIER, PK40, m=40)), INPUT_A)
        self.assertEqual(out, A.rjust(32, b"\x00"))
        self.assertEqual(gas, 2800 + 200 + 2 * 100)  # 3,200

    def test_second_call_same_tx_is_warm(self):
        tx = tx_with(claim_for(LEANSPHINCS_VERIFIER, PK40, m=40))
        call(self.st, tx, INPUT_A)
        _, gas = call(self.st, tx, INPUT_A)
        self.assertEqual(gas, 3_200)

    def test_contract_verifier(self):
        make_keyed(self.st, A, S_VERIFIER, PROGRAM)
        out, gas = call(self.st, tx_with(claim_for(S_VERIFIER, PROGRAM)), INPUT_A)
        self.assertEqual((out, gas), (A.rjust(32, b"\x00"), 10_100))

    def test_same_claim_under_other_verifier(self):
        make_keyed(self.st, A, S_VERIFIER, PROGRAM)
        out, gas = call(self.st, tx_with(claim_for(addr(0x4545), PROGRAM)), INPUT_A)
        self.assertEqual((out, gas), (EMPTY, 10_100))

    def test_64_byte_key_reads_three_slots(self):
        make_keyed(self.st, A, S_VERIFIER, KEY64)
        out, gas = call(self.st, tx_with(claim_for(S_VERIFIER, KEY64)), INPUT_A)
        self.assertEqual(out, A.rjust(32, b"\x00"))
        self.assertEqual(gas, 2800 + 3100 + 3 * 2100)  # 12,200

    def test_bad_key_length_in_row(self):
        words = key_row_words(LEANSPHINCS_VERIFIER, PK40)
        bad = words[0][:20] + bytes([31]) + words[0][21:]
        self.st.storage[(A, KEY_SLOT)] = bad
        out, gas = call(self.st, tx_with(claim_for(LEANSPHINCS_VERIFIER, PK40, m=40)), INPUT_A)
        self.assertEqual((out, gas), (EMPTY, 10_100))

    def test_empty_key_row(self):
        st = State()
        st.code[A] = KEYED_INDICATOR
        out, gas = call(st, tx_with(claim_for(LEANSPHINCS_VERIFIER, PK40, m=40)), INPUT_A)
        self.assertEqual((out, gas), (EMPTY, 10_100))

    def test_secp256k1_verifier_in_row_is_refused(self):
        key = A.rjust(32, b"\x00")
        make_keyed(self.st, A, SECP256K1_VERIFIER, key)
        out, gas = call(self.st, tx_with(claim_for(SECP256K1_VERIFIER, key)), INPUT_A)
        self.assertEqual((out, gas), (EMPTY, 10_100))

    def test_wallet_delegated_account_is_not_covered(self):
        self.st.code[A] = bytes.fromhex("ef0101") + WALLET
        out, gas = call(self.st, tx_with(claim_for(LEANSPHINCS_VERIFIER, PK40, m=40)), INPUT_A)
        self.assertEqual((out, gas), (EMPTY, 5_900))
        self.assertEqual(self.st.bal_storage_reads, [])

    def test_ecdsa_on_default_delegation_is_not_covered(self):
        self.st.code[A] = bytes.fromhex("ef0100") + DEFAULT_ACCOUNT
        out, gas = call(self.st, tx_with(claim_for(LEANSPHINCS_VERIFIER, PK40, m=40)), INPUT_A)
        self.assertEqual((out, gas), (EMPTY, 5_900))

    def test_account_without_code(self):
        st = State()
        out, gas = call(st, tx_with(claim_for(LEANSPHINCS_VERIFIER, PK40, m=40)), INPUT_A)
        self.assertEqual((out, gas), (EMPTY, 5_900))

    def test_not_a_frame_tx(self):
        out, gas = call(self.st, tx_with(claim_for(LEANSPHINCS_VERIFIER, PK40, m=40), frame_tx=False), INPUT_A)
        self.assertEqual((out, gas), (EMPTY, 2_800))
        self.assertEqual(self.st.bal_account_reads, [])

    def test_v28_s0(self):
        out, gas = call(self.st, tx_with(claim_for(LEANSPHINCS_VERIFIER, PK40, v=28, m=40)), encode_input(H, 28, R_A, 0))
        self.assertEqual((out, gas), (EMPTY, 2_800))

    def test_v1_s0(self):
        out, gas = call(self.st, tx_with(), encode_input(H, 1, R_A, 0))
        self.assertEqual((out, gas), (EMPTY, 2_800))

    def test_dirty_r(self):
        out, gas = call(self.st, tx_with(), encode_input(H, 27, R_A | (1 << 160), 0))
        self.assertEqual((out, gas), (EMPTY, 2_800))
        self.assertEqual(self.st.bal_account_reads, [])

    def test_r_zero_is_not_a_claim_pointer(self):
        out, gas = call(self.st, tx_with(), encode_input(H, 27, 0, 0))
        self.assertEqual((out, gas), (EMPTY, 2_800))
        self.assertEqual(self.st.bal_account_reads, [])

    def test_two_signers_in_one_tx(self):
        make_keyed(self.st, B, S_VERIFIER, PROGRAM)
        tx = tx_with(claim_for(LEANSPHINCS_VERIFIER, PK40, m=40), claim_for(S_VERIFIER, PROGRAM, r=R_B))
        self.assertEqual(call(self.st, tx, INPUT_A)[0], A.rjust(32, b"\x00"))
        self.assertEqual(call(self.st, tx, encode_input(H, 27, R_B, 0))[0], B.rjust(32, b"\x00"))

    def test_zero_msg_claim_is_not_a_wildcard(self):
        # A claim whose msg is 32 zero bytes stands for the signature hash, not for any input.
        tx = tx_with(proof_frame(LEANSPHINCS_VERIFIER, PK40, bytes(40)))
        self.assertEqual(call(self.st, tx, INPUT_A), (EMPTY, 10_100))

    def test_key_rotation_takes_effect(self):
        tx = tx_with(claim_for(LEANSPHINCS_VERIFIER, PK40, m=40))
        make_keyed(self.st, A, LEANSPHINCS_VERIFIER, b"\xac" * 40)
        self.assertEqual(call(self.st, tx, INPUT_A)[0], EMPTY)

    def test_out_of_gas_before_code_check(self):
        with self.assertRaises(OutOfGas):
            call(self.st, tx_with(), INPUT_A, gas=5_899)
        self.assertNotIn(A, self.st.accessed_addresses)
        self.assertEqual(self.st.bal_account_reads, [])

    def test_out_of_gas_in_key_read(self):
        with self.assertRaises(OutOfGas):
            call(self.st, tx_with(), INPUT_A, gas=5_900 + 2_099)
        self.assertNotIn(A, self.st.accessed_addresses)       # the halted call is reverted
        self.assertEqual(self.st.bal_account_reads, [A])      # the paid code read stays in the BAL
        self.assertEqual(self.st.bal_storage_reads, [])       # the unpaid slot read does not

    def test_exact_gas_succeeds(self):
        out, _ = call(self.st, tx_with(claim_for(LEANSPHINCS_VERIFIER, PK40, m=40)), INPUT_A, gas=10_100)
        self.assertEqual(out, A.rjust(32, b"\x00"))


class KeystoreBinding(unittest.TestCase):
    """Swapping account_key() for a keystore binding: the claim path itself is unchanged,
    and wallet-delegated accounts get covered if the keystore gives them a key."""

    KEYSTORE = addr(0x8142)  # hypothetical keystore contract, for this test only

    def setUp(self):
        import model
        self.model = model
        self.saved = model.account_key
        ks = self.KEYSTORE

        def keystore_account_key(state, meter, a, code):
            # Row for `a` in the keystore: one cold account access, then two slots.
            meter.consume(model.WARM_ACCESS if ks in state.accessed_addresses else model.COLD_ACCOUNT_ACCESS)
            state.accessed_addresses.add(ks)
            base = int.from_bytes(model.keccak256(a.rjust(32, b"\x00")), "big")
            data = model.sload(state, meter, ks, base) + model.sload(state, meter, ks, base + 1)
            verifier, k = data[:20], data[20]
            if not 32 <= k <= 64:
                return model.SECP256K1_VERIFIER, a.rjust(32, b"\x00")
            return verifier, data[21:21 + k]

        model.account_key = keystore_account_key
        self.st = State()
        self.st.code[A] = bytes.fromhex("ef0101") + WALLET
        base = int.from_bytes(model.keccak256(A.rjust(32, b"\x00")), "big")
        for i, w in enumerate(key_row_words(LEANSPHINCS_VERIFIER, PK40)):
            self.st.storage[(ks, base + i)] = w

    def tearDown(self):
        self.model.account_key = self.saved

    def test_wallet_delegated_account_with_keystore_row(self):
        out, gas = call(self.st, tx_with(claim_for(LEANSPHINCS_VERIFIER, PK40, m=40)), INPUT_A)
        self.assertEqual(out, A.rjust(32, b"\x00"))
        self.assertEqual(gas, 2800 + 3100 + 3000 + 2 * 2100)  # 13,100: the keystore is a second cold account


class EcdsaPathUnchanged(unittest.TestCase):
    PRIV = 0x4C0883A69102937D6231471B5DBB6204FE5129617082792AE468D01A3F362318

    def setUp(self):
        self.st = State()
        self.eoa = address_of(self.PRIV)
        self.v, self.r, self.s = ecdsa_sign(H, self.PRIV, k=0x1234567)
        self.inp = encode_input(H, self.v, self.r, self.s)

    def test_eoa(self):
        out, gas = call(self.st, tx_with(), self.inp)
        self.assertEqual((out, gas), (self.eoa.rjust(32, b"\x00"), 5_900))

    def test_7702_delegated(self):
        self.st.code[self.eoa] = bytes.fromhex("ef0100") + WALLET
        self.assertEqual(call(self.st, tx_with(), self.inp)[0], self.eoa.rjust(32, b"\x00"))

    def test_keyed_account_ecdsa_refused(self):
        make_keyed(self.st, self.eoa, LEANSPHINCS_VERIFIER, PK40)
        out, gas = call(self.st, tx_with(), self.inp)
        self.assertEqual((out, gas), (EMPTY, 5_900))
        self.assertEqual(self.st.bal_storage_reads, [])  # the ECDSA path never reads the key

    def test_wallet_vouch_8565(self):
        self.st.code[self.eoa] = bytes.fromhex("ef0101") + WALLET
        self.assertEqual(call(self.st, tx_with(), self.inp)[0], EMPTY)
        self.st.vouches.add((self.eoa, vouch_key(H, self.v, self.r, self.s)))
        self.assertEqual(call(self.st, tx_with(), self.inp)[0], self.eoa.rjust(32, b"\x00"))

    def test_bad_signature(self):
        out, gas = call(self.st, tx_with(), encode_input(H, 29, self.r, self.s))
        self.assertEqual((out, gas), (EMPTY, 2_800))


if __name__ == "__main__":
    unittest.main()
