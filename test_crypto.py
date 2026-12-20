"""Cross-checks the plain-Python crypto and the constants against Foundry's cast.

Skips the cast checks if cast is not installed.
"""

import shutil
import subprocess
import unittest

from crypto import address_of, ecdsa_recover, ecdsa_sign, keccak256
from model import CLAIM_PREFIX, KEY_SLOT

CAST = shutil.which("cast")


def cast(*args) -> str:
    return subprocess.run([CAST, *args], capture_output=True, text=True, check=True).stdout.strip()


class Keccak(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(keccak256(b"").hex(), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")

    def test_claim_prefix(self):
        self.assertEqual(CLAIM_PREFIX.hex(), "b318af906f47e17c1936a8371099a09afe4c7d4b3c7d06952da7a7d0c7a016d4")

    def test_key_slot_is_erc7201(self):
        inner = int.from_bytes(keccak256(b"eip8141.key"), "big") - 1
        slot = int.from_bytes(keccak256(inner.to_bytes(32, "big")), "big") & ~0xFF
        self.assertEqual(slot, KEY_SLOT)

    def test_multiblock(self):
        data = bytes(range(256)) * 3
        if CAST:
            self.assertEqual("0x" + keccak256(data).hex(), cast("keccak", "0x" + data.hex()))


@unittest.skipUnless(CAST, "cast not installed")
class AgainstCast(unittest.TestCase):
    # Anvil's first test account. Test key only.
    PRIV = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"

    def test_address(self):
        self.assertEqual("0x" + address_of(int(self.PRIV, 16)).hex(), cast("wallet", "address", self.PRIV).lower())

    def test_recover_cast_signature(self):
        h = "0x" + "33" * 32
        sig = cast("wallet", "sign", "--no-hash", "--private-key", self.PRIV, h)[2:]
        r, s, v = int(sig[:64], 16), int(sig[64:128], 16), int(sig[128:130], 16)
        got = ecdsa_recover(bytes.fromhex(h[2:]), v, r, s)
        self.assertEqual("0x" + got.hex(), cast("wallet", "address", self.PRIV).lower())

    def test_own_signer_round_trip(self):
        priv = int(self.PRIV, 16)
        h = bytes([7]) * 32
        v, r, s = ecdsa_sign(h, priv, k=987654321)
        self.assertEqual(ecdsa_recover(h, v, r, s), address_of(priv))


if __name__ == "__main__":
    unittest.main()
