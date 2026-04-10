#!/usr/bin/env python3
"""
Read a .BinDiff SQLite file and emit matched-but-different function pairs as
JSON. Optionally filter by primary address or function name.

A .BinDiff file is a SQLite database with (at minimum) a `function` table:

    id | address1 | name1 | address2 | name2 | similarity | confidence | ...

The original project treats:
  * similarity == 1.0 → identical (not interesting for patch analysis)
  * similarity <  1.0 → matched but different → analyze
  * similarity <= 0.01 → likely refactored, keep but flag

Usage:
    extract_pairs.py --bindiff /path/to/foo.BinDiff --output /path/to/pairs.json
    extract_pairs.py --bindiff foo.BinDiff --filter-primary-addr 0x808c060 0x4011a0
    extract_pairs.py --bindiff foo.BinDiff --filter-primary-name process_frame

Output format (list of dicts, one per pair):
    [
      {
        "primary_addr":      4362086,
        "primary_addr_hex":  "0x4291a6",
        "primary_name":      "process_frame",
        "secondary_addr":    4362350,
        "secondary_addr_hex":"0x4292ae",
        "secondary_name":    "process_frame",
        "similarity":        0.87,
        "confidence":        0.99,
        "key":               "4362086|4362350"   # same format as original project
      },
      ...
    ]
"""

import argparse
import json
import os
import sqlite3
import sys


def _parse_hex_or_int(value: str) -> int:
    value = value.strip()
    if value.lower().startswith("0x"):
        return int(value, 16)
    try:
        return int(value)
    except ValueError:
        return int(value, 16)


def _load_pairs(bindiff_path: str, include_identical: bool = False):
    if not os.path.isfile(bindiff_path):
        raise FileNotFoundError(bindiff_path)

    conn = sqlite3.connect(bindiff_path)
    cur = conn.cursor()
    # Keep the WHERE clause cheap and portable — schemas vary slightly across
    # BinDiff versions but address1/address2/name1/name2/similarity/confidence
    # are present in all public releases.
    if include_identical:
        cur.execute(
            "SELECT address1, name1, address2, name2, similarity, confidence "
            "FROM function ORDER BY id"
        )
    else:
        cur.execute(
            "SELECT address1, name1, address2, name2, similarity, confidence "
            "FROM function WHERE similarity < 1.0 ORDER BY id"
        )
    rows = cur.fetchall()
    conn.close()
    return rows


def _rows_to_pairs(rows):
    pairs = []
    for a1, n1, a2, n2, sim, conf in rows:
        pairs.append(
            {
                "primary_addr": int(a1),
                "primary_addr_hex": hex(int(a1)),
                "primary_name": n1 or "",
                "secondary_addr": int(a2),
                "secondary_addr_hex": hex(int(a2)),
                "secondary_name": n2 or "",
                "similarity": float(sim) if sim is not None else None,
                "confidence": float(conf) if conf is not None else None,
                # Matches bindiff_parser.py L257 key format: f"{p_addr}|{s_addr}"
                "key": f"{int(a1)}|{int(a2)}",
            }
        )
    return pairs


def main():
    ap = argparse.ArgumentParser(
        description="Extract matched-but-different function pairs from a .BinDiff file"
    )
    ap.add_argument("--bindiff", required=True, help="path to the .BinDiff SQLite file")
    ap.add_argument(
        "--output",
        default=None,
        help="output JSON file (default: stdout)",
    )
    ap.add_argument(
        "--include-identical",
        action="store_true",
        help="also include pairs with similarity == 1.0 (normally excluded)",
    )
    ap.add_argument(
        "--filter-primary-addr",
        nargs="*",
        default=None,
        help="only keep pairs whose primary address is in this list (hex or int)",
    )
    ap.add_argument(
        "--filter-primary-name",
        nargs="*",
        default=None,
        help="only keep pairs whose primary function name is in this list",
    )
    args = ap.parse_args()

    rows = _load_pairs(args.bindiff, include_identical=args.include_identical)
    pairs = _rows_to_pairs(rows)

    if args.filter_primary_addr:
        wanted = {_parse_hex_or_int(a) for a in args.filter_primary_addr}
        pairs = [p for p in pairs if p["primary_addr"] in wanted]

    if args.filter_primary_name:
        wanted_names = set(args.filter_primary_name)
        pairs = [p for p in pairs if p["primary_name"] in wanted_names]

    payload = json.dumps(pairs, indent=2, ensure_ascii=False)

    if args.output:
        os.makedirs(os.path.dirname(os.path.abspath(args.output)) or ".", exist_ok=True)
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(payload)
        print(f"wrote {len(pairs)} pairs → {args.output}", file=sys.stderr)
    else:
        print(payload)


if __name__ == "__main__":
    main()
