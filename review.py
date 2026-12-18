"""Validate and display the eight rows of a fresh exercise log."""
import json
import sys
from pathlib import Path
from collections import Counter


def review(path):
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    expected = [[],["multiple_shares"],["delete_attempt","rename_attempt","write_attempt"]]
    expected += [[],[],[],[],["frequent_connections"]]
    levels = ["INFO","MEDIUM","HIGH"] + ["INFO"]*4 + ["MEDIUM"]
    if len(rows) != len(expected):
        raise ValueError("Expected 8 completed sessions in a fresh log")
    print("LIVE | source       | port  | level  | reasons")
    for i,r in enumerate(rows):
        if (r["mode"] != "live" or r["result"] != "done" or r["alerts"]
                or r["reasons"] != expected[i] or r["level"] != levels[i]
                or r["src_ip"] != rows[0]["src_ip"]):
            raise ValueError(f"Unexpected result at row {i+1}")
        print(f'{i+1:>2}   | {r["src_ip"]:<12} | {r["src_port"]:5} | {r["level"]:6} |',
              ", ".join(x.removesuffix("_attempt") for x in r["reasons"]) or "-")
    print("Levels:",dict(Counter(r["level"] for r in rows)))
    print("Targets:",", ".join(x for x in rows[1]["targets"] if "/" in x))
    print("All 8 sessions match the expected results")


if __name__ == "__main__":
    review(Path(sys.argv[1]))
