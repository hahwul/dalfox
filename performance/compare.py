"""Compare JSONL output from resource_loop on the same machine/profile."""
import json
import sys
from pathlib import Path


def read(path):
    return {row["case"]: row for line in Path(path).read_text().splitlines()
            if line.startswith("{") and "case" in (row := json.loads(line))}


if __name__ == "__main__":
    before, after = map(read, sys.argv[1:3])
    print("| Workload | Allocations before → after | Bytes before → after | Time change |")
    print("|---|---:|---:|---:|")
    for name in before.keys() & after.keys():
        a, b = before[name], after[name]
        timing = (b["ns"] / a["ns"] - 1) * 100 if a["ns"] else 0
        print(f'| {name} | {a["allocations"]} → {b["allocations"]} | '
              f'{a["bytes"]} → {b["bytes"]} | {timing:+.1f}% |')
