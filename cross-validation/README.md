# Independent implementation validation

These adapters validate the final Wycheproof file against two implementations
that are independent of the Go generator and the `ascon-c` generation oracle.

Pinned revisions used for the recorded results:

- `meichlseder/pyascon`:
  `ed24e54abf9507d26fa49b46a56091570c7e743e`
- `itzmeanjan/ascon`:
  `31beb2c8bb246709872e86cafa6bbcef74c10f9d`
- `itzmeanjan/subtle` submodule:
  `3eadb75ac9af42fc63e50df1620dce864a85c414`

Vector SHA-256:
`45605555aaf2fa9f35cc90dcbe3544c5c6d404918dac0e2e5b97170a42fa328b`.

## pyascon

```sh
git clone https://github.com/meichlseder/pyascon /tmp/pyascon
git -C /tmp/pyascon checkout ed24e54abf9507d26fa49b46a56091570c7e743e
python3 cross-validation/validate_pyascon.py \
  testvectors/ascon_sp800_232_aead128_test.json \
  --module /tmp/pyascon/ascon.py
```

The adapter checks exact encryption and plaintext recovery for all valid tests,
and rejection of every invalid test.

## itzmeanjan/ascon

```sh
git clone https://github.com/itzmeanjan/ascon /tmp/itz-ascon
git -C /tmp/itz-ascon checkout 31beb2c8bb246709872e86cafa6bbcef74c10f9d
git -C /tmp/itz-ascon submodule update --init --recursive
python3 cross-validation/json_to_tsv.py \
  testvectors/ascon_sp800_232_aead128_test.json /tmp/ascon-vectors.tsv
g++ -std=c++20 -O2 \
  -I/tmp/itz-ascon/include -I/tmp/itz-ascon/subtle/include \
  cross-validation/validate_itzmeanjan.cpp -o /tmp/validate-itz-ascon
/tmp/validate-itz-ascon /tmp/ascon-vectors.tsv
```

The C++ adapter tests each record both one-shot and with AAD and plaintext or
ciphertext supplied one byte at a time through the incremental API.

## Recorded result

Both implementations passed all 252 tests:

| Check | pyascon | itzmeanjan one-shot | itzmeanjan byte-wise |
|---|---:|---:|---:|
| Valid exact encryptions | 128/128 | 128/128 | 128/128 |
| Valid decryptions | 128/128 | 128/128 | 128/128 |
| Invalid vectors rejected | 124/124 | 124/124 | 124/124 |
| Discrepancies | 0 | 0 | 0 |

The C++ API writes provisional plaintext before authentication completes. For
modified-tag tests that provisional plaintext often equals the message, but
`finalize_decrypt` correctly rejects the tag. The adapter treats plaintext as
usable only after successful authentication.
