#!/usr/bin/env python3
"""
CLI mirror of the LangGraph tools used by AgentPatchIdentifier's executor node.
Provides deterministic helpers so Claude (acting as the agent) can read
pseudocode from the unpatched/patched SQLite DBs built during preprocessing.

Subcommands
-----------

schema  — dump the CREATE TABLE statements for every attached DB.
query   — run a read-only SELECT against the attached DBs.
get-code — fetch the pseudocode of one function by (binary_path, hex_addr[, db]).

Multi-DB handling matches the original tools.py: when more than one DB path is
passed, they are ATTACHed to an in-memory connection with aliases derived from
the basename (e.g. unpatched.db → alias `unpatched`). SELECTs must qualify
table references with that alias, e.g. `SELECT pseudocode FROM patched.functions
WHERE func_ea = 4362086 LIMIT 1`.

Usage
-----

    db_tools.py schema  --db-paths unpatched.db patched.db
    db_tools.py query   --db-paths unpatched.db patched.db \\
                        --sql "SELECT func_name FROM patched.functions LIMIT 5"
    db_tools.py get-code --db-paths unpatched.db patched.db \\
                         --binary-path /abs/path/to/bin --addr 0x4291a6 --db unpatched

All subcommands exit non-zero on failure and print an error message.
`get-code` falls back to `binary_path LIKE '%/<basename>'` when the exact path
doesn't match, matching the behavior of tools.get_function_code in the original
project (IDA sometimes records a path with a different prefix than the one you
passed in).
"""

import argparse
import json
import os
import sqlite3
import sys
from typing import List, Optional, Tuple


FORBIDDEN_KEYWORDS = (
    "INSERT",
    "UPDATE",
    "DELETE",
    "DROP",
    "ALTER",
    "CREATE",
    "TRUNCATE",
    "REPLACE",
    "ATTACH",
    "DETACH",
)


def _alias_for_path(path: str, idx: int) -> str:
    base = os.path.splitext(os.path.basename(path))[0]
    alias = "".join(c for c in base if c.isalnum() or c == "_")
    return alias or f"db{idx}"


def _open_connection(db_paths: List[str]) -> Tuple[sqlite3.Connection, List[Tuple[str, str]]]:
    """Return (conn, [(alias, path), ...])."""
    for p in db_paths:
        if not os.path.isfile(p):
            raise FileNotFoundError(f"database not found: {p}")

    if len(db_paths) == 1:
        conn = sqlite3.connect(db_paths[0])
        alias = _alias_for_path(db_paths[0], 0)
        return conn, [(alias, db_paths[0])]

    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    aliases = []
    for i, path in enumerate(db_paths):
        alias = _alias_for_path(path, i)
        cur.execute(f"ATTACH DATABASE ? AS {alias}", (path,))
        aliases.append((alias, path))
    return conn, aliases


def _reject_writes(sql: str) -> Optional[str]:
    upper = sql.strip().upper()
    for kw in FORBIDDEN_KEYWORDS:
        # crude but matches the original: rejects the keyword anywhere in the
        # statement (including in string literals — callers should just use
        # SELECTs).
        if kw in upper:
            return kw
    return None


# ---------------------------------------------------------------------------
# Subcommand implementations
# ---------------------------------------------------------------------------


def cmd_schema(args):
    conn, aliases = _open_connection(args.db_paths)
    out = ["-- Connected Databases --"]

    if len(args.db_paths) == 1:
        alias, path = aliases[0]
        cur = conn.cursor()
        cur.execute("SELECT name, sql FROM sqlite_master WHERE type='table'")
        rows = cur.fetchall()
        out.append(f"\n-- Database: {alias} (path: {path}) --")
        if not rows:
            out.append("(no tables)")
        for name, sql in rows:
            out.append(f"Table: {name}\nSchema:\n{sql}\n")
    else:
        for alias, path in aliases:
            out.append(f"\n-- Database: {alias} (path: {path}) --")
            out.append(f"-- Usage: SELECT ... FROM {alias}.<table> ...")
            cur = conn.cursor()
            cur.execute(
                f"SELECT name, sql FROM {alias}.sqlite_master WHERE type='table'"
            )
            rows = cur.fetchall()
            if not rows:
                out.append("(no tables)")
            for name, sql in rows:
                out.append(f"Table: {name}\nSchema:\n{sql}\n")

    conn.close()
    print("\n".join(out))


def cmd_query(args):
    forbidden = _reject_writes(args.sql)
    if forbidden:
        print(
            f"ERROR: only read-only queries are allowed. Forbidden keyword: {forbidden}",
            file=sys.stderr,
        )
        sys.exit(2)

    conn, _ = _open_connection(args.db_paths)
    try:
        cur = conn.cursor()
        cur.execute(args.sql)
        columns = [d[0] for d in cur.description] if cur.description else []
        rows = cur.fetchall()
    except sqlite3.Error as e:
        msg = str(e)
        if "no such table" in msg.lower():
            msg += (
                "\nHint: with multiple DBs attached you must qualify the table "
                "name with its alias, e.g. `unpatched.functions` or "
                "`patched.functions`. Run `db_tools.py schema` to see the "
                "available aliases."
            )
        print(f"ERROR: {msg}", file=sys.stderr)
        conn.close()
        sys.exit(3)
    conn.close()

    if not rows:
        print("(no rows)")
        return

    if args.json:
        print(json.dumps([dict(zip(columns, r)) for r in rows], ensure_ascii=False, indent=2))
        return

    # Plain text rendering, truncated at 100 rows (same as tools.execute_sql_query)
    out = [" | ".join(columns), "-" * 40]
    for row in rows[:100]:
        out.append(" | ".join(str(x) for x in row))
    if len(rows) > 100:
        out.append(f"... ({len(rows) - 100} more rows truncated)")
    print("\n".join(out))


def _hex_or_int(s: str) -> int:
    s = s.strip()
    if s.lower().startswith("0x"):
        return int(s, 16)
    try:
        return int(s)
    except ValueError:
        return int(s, 16)


def cmd_get_code(args):
    try:
        func_ea = _hex_or_int(args.addr)
    except Exception as e:
        print(f"ERROR: cannot parse --addr {args.addr!r}: {e}", file=sys.stderr)
        sys.exit(2)

    conn, aliases = _open_connection(args.db_paths)

    # Build alias list and restrict to the requested --db if given.
    alias_to_path = dict(aliases)
    preferred = [a for a, _ in aliases]

    if args.db:
        db_value = args.db.strip()
        db_base = os.path.basename(db_value)
        db_base_no_ext = os.path.splitext(db_base)[0]
        target = None
        for alias, path in aliases:
            if db_value == alias:
                target = alias
                break
            if db_base_no_ext == alias:
                target = alias
                break
            if db_base == f"{alias}.db":
                target = alias
                break
            if db_value == path:
                target = alias
                break
        if not target:
            print(
                f"ERROR: unknown --db {args.db!r}. Available aliases: "
                f"{', '.join(alias for alias, _ in aliases)}",
                file=sys.stderr,
            )
            conn.close()
            sys.exit(2)
        preferred = [target]

    cur = conn.cursor()
    row = None

    def _try(sql: str, params: tuple) -> Optional[tuple]:
        try:
            cur.execute(sql, params)
            return cur.fetchone()
        except sqlite3.Error:
            return None

    if len(args.db_paths) == 1:
        row = _try(
            "SELECT pseudocode FROM functions WHERE binary_path = ? AND func_ea = ? LIMIT 1",
            (args.binary_path, func_ea),
        )
        if not row:
            base = os.path.basename(args.binary_path)
            row = _try(
                "SELECT pseudocode FROM functions WHERE binary_path LIKE ? AND func_ea = ? LIMIT 1",
                (f"%/{base}", func_ea),
            )
    else:
        for alias in preferred:
            row = _try(
                f"SELECT pseudocode FROM {alias}.functions "
                f"WHERE binary_path = ? AND func_ea = ? LIMIT 1",
                (args.binary_path, func_ea),
            )
            if row:
                break
        if not row:
            base = os.path.basename(args.binary_path)
            for alias in preferred:
                row = _try(
                    f"SELECT pseudocode FROM {alias}.functions "
                    f"WHERE binary_path LIKE ? AND func_ea = ? LIMIT 1",
                    (f"%/{base}", func_ea),
                )
                if row:
                    break

    conn.close()

    if not row:
        print(
            f"ERROR: function not found for binary {args.binary_path} at "
            f"address {func_ea} (hex: {hex(func_ea)})",
            file=sys.stderr,
        )
        sys.exit(4)

    pseudocode = row[0] or ""
    if not pseudocode.strip():
        print(
            "WARNING: function found but pseudocode is empty (decompilation may have failed)",
            file=sys.stderr,
        )

    sys.stdout.write(pseudocode)
    if not pseudocode.endswith("\n"):
        sys.stdout.write("\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)

    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument(
        "--db-paths",
        nargs="+",
        required=True,
        help="one or more SQLite DB paths (typically unpatched.db and patched.db)",
    )

    sp = sub.add_parser("schema", parents=[shared], help="dump CREATE TABLE for every attached DB")
    sp.set_defaults(func=cmd_schema)

    sp = sub.add_parser("query", parents=[shared], help="run a read-only SELECT")
    sp.add_argument("--sql", required=True, help="SELECT statement to run")
    sp.add_argument("--json", action="store_true", help="render results as JSON instead of a table")
    sp.set_defaults(func=cmd_query)

    sp = sub.add_parser("get-code", parents=[shared], help="fetch pseudocode by (binary_path, addr)")
    sp.add_argument("--binary-path", required=True, help="absolute path of the binary as recorded in IDA")
    sp.add_argument("--addr", required=True, help="function address (hex like 0x401000, or decimal)")
    sp.add_argument(
        "--db",
        default="",
        help="which DB to query when multiple are attached (alias, basename, or full path)",
    )
    sp.set_defaults(func=cmd_get_code)

    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
