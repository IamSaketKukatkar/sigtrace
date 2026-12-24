#!/usr/bin/env python3
"""Measure HAR parser throughput over a directory of .har files.

Usage:
    python scripts/measure_parser.py /path/to/har/files

Prints how many files parsed, how many failed, total requests, and MB/s.
Does not touch the network. Point it at, for example, the test fixtures of an
open-source HAR library you have cloned (and whose licence you have checked).
"""

from __future__ import annotations

import glob
import os
import sys
import time

from sigtrace.har import HarError, load_captures


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 2
    files = sorted(glob.glob(os.path.join(argv[1], "*.har")))
    if not files:
        print(f"no .har files under {argv[1]}")
        return 1
    ok = fail = requests = warnings = 0
    total_bytes = 0
    start = time.perf_counter()
    for path in files:
        total_bytes += os.path.getsize(path)
        try:
            caps, warns = load_captures(path)
            ok += 1
            requests += len(caps)
            warnings += len(warns)
        except HarError as exc:
            fail += 1
            print(f"FAIL {os.path.basename(path)}: {exc}")
    elapsed = time.perf_counter() - start
    print(f"files={len(files)} parsed_ok={ok} failed={fail} requests={requests} warnings={warnings}")
    print(
        f"bytes={total_bytes} ({total_bytes / 1e6:.2f} MB) "
        f"time={elapsed * 1000:.1f}ms throughput={total_bytes / 1e6 / elapsed:.1f} MB/s"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
