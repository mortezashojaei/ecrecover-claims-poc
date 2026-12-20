# ecRecover from claims: executable model

An executable model of the `ecRecover` precompile with the claim path proposed in "Verify ecRecover from Claims". For an account whose ECDSA key is off, the precompile looks up the account's post-quantum key and returns the account's address when the transaction proves a claim of that key over the input.

Pure Python 3.10+, no dependencies. Keccak-256 and secp256k1 recovery are implemented in `crypto.py` and cross-checked against Foundry's `cast`.

```bash
python3 -m unittest -v
python3 vectors.py
```

## What is modeled

- EIP-8151 on ethereum/EIPs master (`c1f411a`), with the `VOUCH` storage of EIP-8565.
- The account key, behind one function (`account_key` in `model.py`). It is bound to the layout of PR #12975 (keyed account, `verifier || k || key` from `KEY_SLOT`). A test swaps in a keystore binding to show that the claim path itself doesn't change, and that wallet-delegated accounts get covered if a keystore gives them a key.
- Claims, `resolve_claim` and `HASCLAIM` from EIP-8141.
- Gas, warm sets and EIP-7928 reads for every path, including out-of-gas halts.

PR #12975 (key layout) and PR #12932 (40-byte leanSPHINCS key and message) are both still open. The tests and vectors follow #12932. On master, leanSPHINCS is still a 36-byte key with a 32-byte message.

## What is not

- RLP and the real signature hash. A test supplies `sig_hash_40`.
- Proof verification. Every proof frame in a test transaction is taken as valid, as it is in any valid transaction.
- Pure context, frame execution and the mempool.

## Files

| File | |
|---|---|
| `model.py` | The precompile, with the EIP-8151/8565 path and the claim path |
| `crypto.py` | Keccak-256, SHAKE256 wrapper, secp256k1 recovery |
| `test_ecrecover.py` | One test per row of the EIP's test-case table, plus ECDSA-path checks |
| `test_crypto.py` | Cross-checks against `cast` (skipped without Foundry) |
| `vectors.py` | Prints the vectors used in the EIP and writes `vectors.json` |

## Gas, as modeled

| Path | Cold | Warm |
|---|---|---|
| `s ≠ 0`, recovery fails | 2,800 | 2,800 |
| `s ≠ 0`, recovery succeeds (EIP-8151) | 5,900 | 3,000 |
| Claim pointer, account not keyed | 5,900 | 3,000 |
| Claim pointer, keyed, key ≤ 43 bytes | 10,100 | 3,200 |
| Claim pointer, keyed, key > 43 bytes | 12,200 | 3,300 |

When the named account is `tx.sender`, its `VERIFY` frame has already read the account and its key slots, so the warm column applies.

These numbers follow EIP-8151 as it is on master. The Eisblume decision log says `ecRecover` will cost "2,800 incl. the 200 code check" and need a warm address. That change isn't in any PR yet; if it lands, this table changes with it.

## License

CC0 1.0. See `LICENSE`.
