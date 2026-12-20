"""Prints the test vectors used in the EIP draft and writes vectors.json."""

import json

from model import (
    CLAIM_PREFIX, KEY_SLOT, KEYED_INDICATOR, LEANSPHINCS_VERIFIER, addr, claim_digest, encode_input,
    key_row_words,
)

H = b"\x33" * 32
A = addr(0x1111111111111111111111111111111111111111)
R_A = int.from_bytes(A, "big")
S_VERIFIER = addr(0x4444444444444444444444444444444444444444)


def hx(b: bytes) -> str:
    return "0x" + b.hex()


def main():
    out = {
        "CLAIM_PREFIX": hx(CLAIM_PREFIX),
        "KEY_SLOT": hex(KEY_SLOT),
        "keyed_indicator": hx(KEYED_INDICATOR),
        "h": hx(H),
        "A": hx(A),
        "input_v27": hx(encode_input(H, 27, R_A, 0)),
        "digest40_v27": hx(claim_digest(H, 27, R_A, 0)),
        "digest40_v28": hx(claim_digest(H, 28, R_A, 0)),
        "key_rows": {
            "leanSPHINCS_pk40_0xab": [hx(w) for w in key_row_words(LEANSPHINCS_VERIFIER, b"\xab" * 40)],
            "S_program32_0xcd": [hx(w) for w in key_row_words(S_VERIFIER, b"\xcd" * 32)],
            "S_key64_0xcd": [hx(w) for w in key_row_words(S_VERIFIER, b"\xcd" * 64)],
        },
    }
    d = claim_digest(H, 27, R_A, 0)
    out["claim_leanSPHINCS_pk40_m40"] = hx(bytes([40, 40]) + b"\xab" * 40 + d)
    out["claim_S_program32_m32"] = hx(bytes([32, 32]) + b"\xcd" * 32 + d[:32])
    with open("vectors.json", "w") as f:
        json.dump(out, f, indent=2)
        f.write("\n")
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
