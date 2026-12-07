#!/usr/bin/env python3
"""Rewrite an OpenAPI spec, given as JSON or YAML flow content, as canonical JSON in place.

algod.oas3.yml is the source of truth and is kept in canonical JSON form (2-space indent,
sorted keys, raw UTF-8, trailing newline) so that edits diff cleanly. TestOpenAPISpecValidity
rejects any other formatting; run `make fmt-spec` after editing the spec by hand.
"""

import json
import sys


def main():
    path = sys.argv[1]
    with open(path) as f:
        spec = json.load(f)
    with open(path, "w") as f:
        json.dump(spec, f, indent=2, sort_keys=True, ensure_ascii=False)
        f.write("\n")


if __name__ == "__main__":
    main()
