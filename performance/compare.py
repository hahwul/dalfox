"""Compare resource_loop JSONL from the same machine and build profile."""
import json
import sys
from pathlib import Path


def read(path):
    rows = {}
    for line in Path(path).read_text().splitlines():
        if not line.startswith("{"):
            continue
        row = json.loads(line)
        if not isinstance(row, dict) or "case" not in row:
            continue
        name = row["case"]
        if not isinstance(name, str) or name in rows:
            raise ValueError(f"duplicate workload: {name}")
        if any(type(row.get(k)) is not int or row[k] < 0 for k in ["ns", "allocations", "bytes"]):
            raise ValueError(f"invalid metrics: {name}")
        rows[name] = row
    if not rows:
        raise ValueError(f"no workload measurements: {path}")
    return rows


def compare(before, after):
    missing = before.keys() - after.keys()
    if missing:
        raise ValueError(f"missing workloads: {', '.join(sorted(missing))}")
    print("| Workload | Allocations before → after | Bytes before → after | Byte change | Time change |")
    print("|---|---:|---:|---:|---:|")
    for name in sorted(before.keys() & after.keys()):
        a, b = before[name], after[name]
        timing = (b["ns"] / a["ns"] - 1) * 100 if a["ns"] else 0
        memory = (b["bytes"] / a["bytes"] - 1) * 100 if a["bytes"] else 0
        print(f'| {name} | {a["allocations"]} → {b["allocations"]} | '
              f'{a["bytes"]} → {b["bytes"]} | {memory:+.1f}% | {timing:+.1f}% |')
    added = after.keys() - before.keys()
    if added:
        print("\nAdditional workloads: " + ", ".join(sorted(added)) + ".")


if __name__ == "__main__":
    compare(*map(read, sys.argv[1:3]))
