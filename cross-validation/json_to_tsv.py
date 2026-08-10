#!/usr/bin/env python3
import argparse
import json
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("vectors", type=Path)
ap.add_argument("output", type=Path)
args = ap.parse_args()
doc = json.loads(args.vectors.read_text())
fields = ("tcId", "result", "key", "iv", "aad", "msg", "ct", "tag")
tests = [test for group in doc["testGroups"] for test in group["tests"]]
assert doc["numberOfTests"] == len(tests)
assert all("\t" not in str(t[x]) and "\n" not in str(t[x]) for t in tests for x in fields)
args.output.write_text("".join("\t".join(str(t[x]) for x in fields) + "\n" for t in tests))
print(f"wrote {len(tests)} vectors to {args.output}")
