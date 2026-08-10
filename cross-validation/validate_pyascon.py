#!/usr/bin/env python3
"""Run a Wycheproof-style Ascon-AEAD128 JSON file against pyascon's module API.

pyascon's ascon_encrypt returns ciphertext || 16-byte tag; ascon_decrypt accepts
that same concatenated value and returns plaintext, or None on tag failure.
The JSON keeps ct and tag separate, so this adapter joins/splits them explicitly.
"""
import argparse
import importlib.util
import json
import sys
from collections import Counter
from pathlib import Path


def load_pyascon(module_path: Path):
    spec = importlib.util.spec_from_file_location("pyascon_under_test", module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {module_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def hx(value: str) -> bytes:
    return bytes.fromhex(value)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("vectors", type=Path)
    ap.add_argument("--module", type=Path, required=True,
                    help="path to cloned pyascon ascon.py")
    args = ap.parse_args()

    pyascon = load_pyascon(args.module)
    doc = json.loads(args.vectors.read_text())
    failures = []
    results = Counter()
    operations = Counter()

    for group_index, group in enumerate(doc["testGroups"]):
        if (group.get("type"), group.get("keySize"), group.get("ivSize"), group.get("tagSize")) != ("AeadTest", 128, 128, 128):
            raise ValueError(f"unsupported group {group_index}: {group!r}")
        for test in group["tests"]:
            tcid = test["tcId"]
            key, nonce, aad, msg = map(hx, (test["key"], test["iv"], test["aad"], test["msg"]))
            ct, tag = hx(test["ct"]), hx(test["tag"])
            combined = ct + tag
            expected = test["result"]
            results[expected] += 1

            # Decrypt every vector. This is the operation whose expected result
            # distinguishes valid from invalid vectors.
            try:
                recovered = pyascon.ascon_decrypt(key, nonce, aad, combined, "Ascon-AEAD128")
                operations["decrypt"] += 1
            except Exception as exc:
                failures.append((tcid, "decrypt-exception", type(exc).__name__, str(exc)))
                continue

            if expected == "valid":
                if recovered != msg:
                    failures.append((tcid, "valid-decrypt", recovered.hex() if recovered is not None else None, test["msg"]))
                # Encrypt valid vectors only: invalid vectors deliberately carry
                # modified inputs/ciphertext/tag and therefore are decrypt-only tests.
                try:
                    generated = pyascon.ascon_encrypt(key, nonce, aad, msg, "Ascon-AEAD128")
                    operations["encrypt"] += 1
                except Exception as exc:
                    failures.append((tcid, "encrypt-exception", type(exc).__name__, str(exc)))
                    continue
                if generated != combined:
                    failures.append((tcid, "valid-encrypt", generated.hex(), (test["ct"] + test["tag"])))
            elif expected == "invalid":
                if recovered is not None:
                    failures.append((tcid, "invalid-accepted", recovered.hex(), None))
            else:
                failures.append((tcid, "unknown-result", expected, None))

    print(f"vectors={sum(results.values())} valid={results['valid']} invalid={results['invalid']}")
    print(f"decrypt_attempted={operations['decrypt']} valid_encrypt_attempted={operations['encrypt']}")
    print(f"failures={len(failures)}")
    for failure in failures:
        print("FAIL", *failure, sep="\t")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
