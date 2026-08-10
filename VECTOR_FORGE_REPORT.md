# Vector Forge report: NIST SP 800-232 Ascon-AEAD128

## Scope

This work targets only **Ascon-AEAD128 standardized by NIST SP 800-232**. It
does not reuse ciphertexts from Wycheproof's `ASCON128`, `ASCON128A`, or
`ASCON80PQ` files, which describe pre-standardization Ascon v1.2 algorithms.
The standardized algorithm has a 128-bit key, nonce, and tag; a 128-bit rate;
12 initialization/finalization rounds; and 8 intermediate rounds.

The important compatibility-breaking changes represented here are the
standardized IV (`0x00001000808c0001` as a state word), little-endian byte
mapping, `0x01` padding in the standardized byte mapping, and the standardized
domain-separation bit in `S4`.

## Implementations and independent oracle

1. `internal/ascon`: a pure-Go adaptation of CIRCL v1.6.5's
   pre-standardization implementation, changed to follow SP 800-232. This is
   the mutation target.
2. `vendor/ascon-c/crypto_aead/asconaead128/ref`: the current C reference
   implementation. `tools/reforacle/main.c` exposes it as an independent
   command-line oracle.

Every valid generated vector is compared byte-for-byte with the C oracle.
The fixed KAT with key `000102...0f`, nonce `101112...1f`, and empty AAD and
plaintext produces tag `4f9c278211bec9316bf68f46ee8b2ec6` in both
implementations.

## Harness

`internal/ascon/vectors_test.go` reads Wycheproof JSON and checks:

- valid encryption output exactly matches ciphertext and tag;
- valid decryption returns the exact plaintext;
- every invalid vector is rejected.

`cmd/checkvectors` runs the same assertions while reporting the first killing
test-case ID. The generated file validates against Wycheproof's
`aead_test_schema_v1.json`; see `mutation-results/vectorlint.log`.

## Baseline

`testvectors/baseline.json` has 198 tests. It follows the shape of the original
Wycheproof Ascon generator: lengths 0 through 33, 63/64/65, 224, 255, 256, and
257, plus standard Wycheproof tag modifications. Outputs were regenerated for
SP 800-232 rather than copied from v1.2. It also contains the published
ascon-c KAT.

Gremlins v0.6.0 was run with all relevant optional operator families enabled,
one worker, and timeout coefficient 100:

| Metric | Baseline |
|---|---:|
| Attempted mutants | 162 |
| Killed | 159 |
| Lived | 1 |
| Not covered | 0 |
| Timed out | 2 |
| Efficacy (Gremlins definition) | 99.375% |
| Mutator coverage | 100% |

Full machine-readable and text results are in
`mutation-results/baseline.json` and `mutation-results/baseline.log`.

## Escape analysis

Trailmark found 36 nodes, 13 functions, and 80 call edges in the small target;
all relevant code was reachable through `Seal` or `Open`.

- The sole lived mutant changes `cap(in) >= total` to `cap(in) > total` in
  `sliceForAppend`. This only changes whether an exactly-sized destination
  capacity is reused or reallocated. Returned bytes and AEAD behavior are
  identical, so it is an equivalent/API-allocation mutant, not a missing
  cryptographic vector.
- One timeout changes the inner full-block loop increment so that it never
  advances.
- One timeout changes the permutation round increment so that it moves away
  from the termination condition.

The two timeouts were inspected and classified as non-terminating mutants,
not authentication escapes. No reachable semantic cryptographic mutant
survived.

## Targeted vectors

The final file adds 54 tests (252 total), independently covering:

- empty, one-byte, 7/8/9-byte, 15/16/17-byte, and 31/32/33-byte boundaries;
- exact-rate AAD and plaintext, including their required final padded block;
- unequal multi-block AAD/plaintext and a 257-byte/513-byte long case;
- every key/nonce byte position with asymmetric bit patterns;
- all-zero, all-one, and deterministic nonuniform data;
- tag-bit changes across both 64-bit tag halves;
- ciphertext changes at word, rate, and partial-final-block boundaries;
- one-fault key, nonce, and AAD changes.

### Explicit specification-fault campaign

Gremlins' local operators do not directly express several likely porting bugs,
so `tools/manual_mutants.py` injects 18 deliberate semantic faults. The 54
new targeted tests were run alone against every fault. All 18 were killed:

| Fault | First targeted tcId |
|---|---:|
| Big-endian word loads/stores | 199 |
| Pre-standardization IV | 199 |
| Pre-standardization padding bit | 199 |
| Pre-standardization domain-separation bit | 199 |
| Omitted domain separation | 199 |
| AAD exact-block `>=`/`>` error | 207 |
| Plaintext exact-block `>=`/`>` error | 207 |
| Six instead of eight intermediate rounds | 201 |
| Omitted first initialization key xor | 199 |
| Omitted second initialization key xor | 199 |
| Wrong finalization key lane | 199 |
| Omitted final tag key xors | 199 |
| Omitted message padding | 199 |
| Wrong partial-block decryption state insertion | 200 |
| Wrong full-block decryption state replacement | 207 |
| Authentication checks only first 64 tag bits | 241 |
| Omitted round constants | 199 |
| Wrong `x0` diffusion rotation | 199 |

The complete baseline/targeted mapping is in
`mutation-results/manual-mutants.json`.

## After run and delta

| Metric | Baseline (198) | Final (252) | Delta |
|---|---:|---:|---:|
| Attempted mutants | 162 | 162 | 0 |
| Killed | 159 | 159 | 0 |
| Lived | 1 equivalent | 1 equivalent | 0 |
| Not covered | 0 | 0 | 0 |
| Timed out | 2 non-terminating | 2 non-terminating | 0 |
| Efficacy | 99.375% | 99.375% | 0 pp |

The generated baseline already killed every non-equivalent local Gremlins
mutant, so the additions cannot improve that score. Their measurable value is
shown by the independent semantic-fault campaign: the targeted subset alone
kills all 18 SP 800-232-specific and implementation-logic faults. This is the
"proactive vector" case described by Vector Forge.

## Deliverables

- `testvectors/ascon_sp800_232_aead128_test.json` — proposed Wycheproof vector
  file, Apache-2.0-compatible project artifact.
- `cmd/genvectors` — deterministic generator with mandatory C cross-check when
  `bin/ascon-ref` is present.
- `internal/ascon` — pure-Go standardized implementation and vector harness.
- `tools/manual_mutants.py` — repeatable semantic mutation campaign.
- `mutation-results/` — baseline, final, manual-mutant, Trailmark, and schema
  validation evidence.

## Limitations and follow-up

The vector schema fixes key, nonce, and tag sizes at 128 bits, so API-level
wrong-length tests are better kept in implementation tests rather than encoded
as ordinary `AeadTest` cases. Before an upstream PR, Wycheproof maintainers may
wish to adjust naming, source metadata, or trim redundant pseudorandom cases;
mutation-killing boundary and negative cases should be retained.

## Additional independent implementation validation

After generation and mutation testing, the complete final file was also tested
against two implementations not used to generate its expected outputs:

- `meichlseder/pyascon` at
  `ed24e54abf9507d26fa49b46a56091570c7e743e`: 128/128 valid exact
  encryptions and decryptions passed; 124/124 invalid vectors were rejected.
- `itzmeanjan/ascon` at
  `31beb2c8bb246709872e86cafa6bbcef74c10f9d`: the same 252/252 result both
  through one-shot calls and with AAD/plaintext/ciphertext split into one-byte
  incremental calls.

No discrepancies were found. Reproducible adapters, pinned revisions, and
captured output are in `cross-validation/`.
