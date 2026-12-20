"""Executable model of the ecRecover precompile with the claim path.

What this models:
- EIP-8151 as on ethereum/EIPs master, with the vouch of EIP-8565.
- The proposed claim path for accounts whose ECDSA key is off. It reads the
  account key through account_key(), bound here to the layout of
  ethereum/EIPs PR #12975 (keyed account 0xef0101 || DEFAULT_ACCOUNT,
  verifier || k || key stored from KEY_SLOT). A keystore would replace only
  that function.
- Claims, resolve_claim and HASCLAIM as EIP-8141 defines them.

What it does not model: RLP and the real signature hash (a test supplies
sig_hash_40), proof verification (every proof frame in a Tx is taken as
valid, as it is in any valid transaction), pure context, and frames.
"""

from dataclasses import dataclass, field

from crypto import ecdsa_recover, keccak256, shake256

# ------------------------------------------------------------------ constants


def addr(n: int) -> bytes:
    return n.to_bytes(20, "big")


SECP256K1_VERIFIER = addr(0x81A1)        # EIP-8141, provisional
LEANSPHINCS_VERIFIER = addr(0x81A3)      # EIP-8141, provisional
DEFAULT_ACCOUNT = addr(0x8141)           # PR #12975, provisional
KEY_SLOT = 0x4CF110AF0614B7ABFDF5BFD60516D2AF6541BC1D8BEA938B4179B8D8C495C500  # PR #12975, ERC-7201("eip8141.key")
KEYED_INDICATOR = bytes.fromhex("ef0101") + DEFAULT_ACCOUNT
DELEGATION_7702 = bytes.fromhex("ef0100")
ECDSA_DISABLED = bytes.fromhex("ef0101")   # EIP-7851

CLAIM_PREFIX = keccak256(b"ecrecover claim")

BASE_GAS = 2800                # EIP-8151
COLD_ACCOUNT_ACCESS = 3000     # EIP-8038
WARM_ACCESS = 100              # EIP-8038
COLD_STORAGE_ACCESS = 2100     # EIP-8038 (cold SLOAD)

EMPTY = b""


class OutOfGas(Exception):
    pass


# ---------------------------------------------------------------------- state


@dataclass
class State:
    code: dict = field(default_factory=dict)                 # address -> raw code
    storage: dict = field(default_factory=dict)              # (address, slot) -> 32-byte word
    accessed_addresses: set = field(default_factory=set)
    accessed_storage_keys: set = field(default_factory=set)
    vouches: set = field(default_factory=set)                # EIP-8565: (address, key)
    bal_account_reads: list = field(default_factory=list)    # EIP-7928
    bal_storage_reads: list = field(default_factory=list)    # EIP-7928

    def raw_code(self, a: bytes) -> bytes:
        return self.code.get(a, b"")

    def word(self, a: bytes, slot: int) -> bytes:
        return self.storage.get((a, slot), bytes(32))


@dataclass
class Frame:
    mode: str           # "PROOF", "VERIFY", "SENDER", "DEFAULT"
    target: bytes       # None stands for tx.sender, as in EIP-8141
    data: bytes = b""


@dataclass
class Tx:
    is_frame_tx: bool = True
    frames: list = field(default_factory=list)
    sender: bytes = bytes(20)
    sig_hash_40: bytes = bytes(range(1, 41))   # stand-in for compute_sig_hash_40(tx)


class Meter:
    def __init__(self, limit: int):
        self.limit = limit
        self.used = 0

    def consume(self, n: int):
        if self.used + n > self.limit:
            raise OutOfGas()
        self.used += n


# ------------------------------------------------------------ EIP-8141 claims


def claim_length(data: bytes) -> int:
    assert len(data) >= 2
    k, m = data[:2]
    assert 32 <= k <= 64 and 32 <= m <= 64
    assert len(data) >= 2 + k + m and any(data[2:2 + k])
    return 2 + k + m


def resolve_claim(data: bytes, sig_hash_40: bytes) -> bytes:
    end = claim_length(data)
    start = 2 + data[0]
    m = data[1]
    if m in (32, 40) and data[start:end] == bytes(m):
        return data[:start] + sig_hash_40[:m]
    return data[:end]


def hasclaim(tx: Tx, verifier32: bytes, slice_: bytes) -> bool:
    """HASCLAIM(verifier, offset, length) on a memory slice, as EIP-8141 defines it."""
    try:
        if claim_length(slice_) != len(slice_):
            return False
    except AssertionError:
        return False
    want = resolve_claim(slice_, tx.sig_hash_40)
    for f in tx.frames:
        target = f.target if f.target is not None else tx.sender
        if f.mode == "PROOF" and target.rjust(32, b"\x00") == verifier32:
            if resolve_claim(f.data, tx.sig_hash_40) == want:
                return True
    return False


# --------------------------------------------------------------- the proposal


def claim_pointer(tx: Tx, v: int, r: int, s: int):
    """The account A an input names, or None if the input is not a claim pointer."""
    # r = 0 is left to the r = 0 design sketched in EIP-8141's rationale.
    if s != 0 or not tx.is_frame_tx or v != 27 or r == 0 or r >> 160 != 0:
        return None
    return r.to_bytes(32, "big")[12:]


def claim_digest(h: bytes, v: int, r: int, s: int) -> bytes:
    words = h + v.to_bytes(32, "big") + r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return shake256(CLAIM_PREFIX + words, 40)


def sload(state: State, meter: Meter, a: bytes, slot: int) -> bytes:
    """A storage read of `a` as SLOAD executed by `a` charges it (EIP-2929 / EIP-8038)."""
    cold = (a, slot) not in state.accessed_storage_keys
    meter.consume(COLD_STORAGE_ACCESS if cold else WARM_ACCESS)
    state.accessed_storage_keys.add((a, slot))
    state.bal_storage_reads.append((a, slot))
    return state.word(a, slot)


def account_key(state: State, meter: Meter, a: bytes, code: bytes):
    """The account key of `a` as EIP-8141 would define it, with the binding of PR #12975:
    a keyed account reads its key row from KEY_SLOT, every other account has its ECDSA key.
    None where #12975's account_key() would revert on a malformed row.

    This is the one function a keystore binding would replace."""
    if code != KEYED_INDICATOR:
        return SECP256K1_VERIFIER, a.rjust(32, b"\x00")
    data = sload(state, meter, a, KEY_SLOT) + sload(state, meter, a, KEY_SLOT + 1)
    verifier, k = data[:20], data[20]
    if not 32 <= k <= 64:
        return None
    if k > 43:
        data += sload(state, meter, a, KEY_SLOT + 2)
    return verifier, data[21:21 + k]


def code_check(state: State, meter: Meter, a: bytes) -> bytes:
    """EIP-8151 steps 3-5: charge, then warm, record and read the raw code."""
    meter.consume((WARM_ACCESS if a in state.accessed_addresses else COLD_ACCOUNT_ACCESS) + WARM_ACCESS)
    state.accessed_addresses.add(a)
    state.bal_account_reads.append(a)
    return state.raw_code(a)


def claim_path(state: State, tx: Tx, meter: Meter, a: bytes, h: bytes, v: int, r: int, s: int) -> bytes:
    code = code_check(state, meter, a)
    if len(code) != 23 or code[:3] != ECDSA_DISABLED:
        return EMPTY
    row = account_key(state, meter, a, code)
    if row is None:
        return EMPTY
    verifier, key = row
    if verifier == SECP256K1_VERIFIER:
        return EMPTY
    d = claim_digest(h, v, r, s)
    for m in (32, 40):
        msg = d[:m]
        if msg == bytes(m):
            continue
        if hasclaim(tx, verifier.rjust(32, b"\x00"), bytes([len(key), m]) + key + msg):
            return a.rjust(32, b"\x00")
    return EMPTY


# ------------------------------------------------------ EIP-8151 + EIP-8565


def vouch_key(h: bytes, v: int, r: int, s: int) -> bytes:
    return keccak256(h + v.to_bytes(32, "big") + r.to_bytes(32, "big") + s.to_bytes(32, "big"))


def ecdsa_path(state: State, meter: Meter, h: bytes, v: int, r: int, s: int) -> bytes:
    a = ecdsa_recover(h, v, r, s)
    if a is None:
        return EMPTY
    code = code_check(state, meter, a)
    if len(code) == 0 or (len(code) == 23 and code[:3] == DELEGATION_7702):
        return a.rjust(32, b"\x00")
    if (a, vouch_key(h, v, r, s)) in state.vouches:
        return a.rjust(32, b"\x00")
    return EMPTY


# ------------------------------------------------------------------ precompile


def ecrecover(state: State, tx: Tx, data: bytes, gas: int):
    """Returns (output, gas_used). Raises OutOfGas, after which the caller restores
    accessed_addresses / accessed_storage_keys as for any halted call. The block
    access list keeps the reads that were paid for (EIP-8151, EIP-7928)."""
    data = data[:128].ljust(128, b"\x00")
    h = data[0:32]
    v = int.from_bytes(data[32:64], "big")
    r = int.from_bytes(data[64:96], "big")
    s = int.from_bytes(data[96:128], "big")

    meter = Meter(gas)
    meter.consume(BASE_GAS)

    if s != 0:
        return ecdsa_path(state, meter, h, v, r, s), meter.used

    a = claim_pointer(tx, v, r, s)
    if a is None:
        return EMPTY, meter.used
    return claim_path(state, tx, meter, a, h, v, r, s), meter.used


# ------------------------------------------------------------ helpers for tests


def encode_input(h: bytes, v: int, r: int, s: int) -> bytes:
    return h + v.to_bytes(32, "big") + r.to_bytes(32, "big") + s.to_bytes(32, "big")


def key_row_words(verifier: bytes, key: bytes) -> list:
    """The words set-key of PR #12975 stores from KEY_SLOT."""
    b = verifier + bytes([len(key)]) + key
    b += b"\x00" * (-len(b) % 32)
    n = 2 if len(key) <= 43 else 3
    return [b[32 * i:32 * i + 32] for i in range(n)]


def make_keyed(state: State, a: bytes, verifier: bytes, key: bytes):
    state.code[a] = KEYED_INDICATOR
    for i, w in enumerate(key_row_words(verifier, key)):
        state.storage[(a, KEY_SLOT + i)] = w


def proof_frame(verifier: bytes, key: bytes, msg: bytes, proof: bytes = b"\x00" * 8) -> Frame:
    return Frame("PROOF", verifier, bytes([len(key), len(msg)]) + key + msg + proof)
