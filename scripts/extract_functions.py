"""
IDA Pro script — dump pseudocode of every user function into a SQLite DB.

Invoked by preprocess.sh via:
    idat64 -A -P+ -S"extract_functions.py <db_path> [1]" <binary>

ARGV[1] = absolute path to the output SQLite DB (will be created if missing)
ARGV[2] = "1" to include library functions, anything else / omitted → skip them

Writes into table `functions(id, binary_path, func_ea, func_name, pseudocode,
created_at)` with UNIQUE(binary_path, func_ea).

Ported from AgentPatchIdentifier/src/IDA_part/extract_functions.py — same
schema and same library-skip heuristics.
"""

import idaapi
import idautils
import idc
import ida_name
import ida_funcs
import ida_hexrays
import os
import re
import sqlite3
import time


class FunctionExtractor:
    def __init__(self, skip_library_functions=True):
        self.binary_path = idc.get_input_file_path()
        self.skip_library_functions = skip_library_functions

    def _is_library_function(self, func_ea):
        func = ida_funcs.get_func(func_ea)
        if not func:
            return False
        if func.flags & idaapi.FUNC_LIB:
            return True

        name = self._get_demangled_func_name(func_ea)
        lib_prefixes = ['_', '__', 'std::', 'boost::', 'Qt', 'operator']
        for p in lib_prefixes:
            if name.startswith(p):
                return True

        lib_patterns = [
            'memcpy', 'memset', 'malloc', 'free', 'strlen', 'strcpy', 'strcmp',
            'printf', 'scanf', 'sprintf', 'fprintf', 'fopen', 'fclose',
            'atoi', 'atol', 'strtol', 'strtod',
        ]
        for pat in lib_patterns:
            if name == pat or name.endswith(f'@{pat}'):
                return True

        seg = idaapi.getseg(func_ea)
        if seg:
            seg_name = idaapi.get_segm_name(seg) or ''
            for lib_seg in ('.plt', '.plt.got', '.plt.sec', 'extern'):
                if lib_seg in seg_name.lower():
                    return True

        return False

    def _clean_mangled(self, s):
        suffix_re = re.compile(r'\.(?:isra|constprop|part|clone)\.\d+$')
        s = s.strip()
        s = re.sub(r'^(?:__imp__?|_imp__|j_)', '', s)
        s = suffix_re.sub('', s)
        return s

    def try_demangle(self, name):
        cand = self._clean_mangled(name)
        masks = [
            idc.get_inf_attr(idc.INF_LONG_DN),
            0,
            getattr(ida_name, 'MNG_LONG_FORM', 0),
            getattr(ida_name, 'MNG_SHORT_FORM', 0),
        ]
        for m in masks:
            d = ida_name.demangle_name(cand, m)
            if d:
                return d
        m = re.match(r'^_([A-Za-z_]\w*)@\d+$', cand)
        if m:
            return m.group(1)
        return None

    def _get_demangled_func_name(self, func_ea):
        raw = idc.get_name(func_ea, 0)
        dm = self.try_demangle(raw)
        if not dm:
            dm = idc.get_name(func_ea, idc.GN_DEMANGLED | idc.GN_LONG)
        return (dm or raw or '').strip()


def _ensure_schema(conn):
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS functions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            binary_path TEXT NOT NULL,
            func_ea INTEGER NOT NULL,
            func_name TEXT,
            pseudocode TEXT,
            created_at INTEGER NOT NULL,
            UNIQUE(binary_path, func_ea)
        )
        """
    )
    conn.commit()


def _get_pseudo_lines(cfunc):
    sv = cfunc.get_pseudocode()
    out = []
    for sline in sv:
        line = idaapi.tag_remove(sline.line)
        if line.startswith("//"):
            continue
        out.append(line)
    return out


def _store_function(conn, extractor, ea, include_library):
    if not include_library and extractor._is_library_function(ea):
        return
    if not ida_funcs.get_func(ea):
        return

    name = extractor._get_demangled_func_name(ea)
    try:
        cfunc = ida_hexrays.decompile(ea)
    except ida_hexrays.DecompilationFailure:
        cfunc = None
    except Exception as e:
        print(f"[!] decompile failed at 0x{ea:X}: {e}")
        cfunc = None

    pseudo_text = "\n".join(_get_pseudo_lines(cfunc)) if cfunc else None

    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO functions(binary_path, func_ea, func_name, created_at, pseudocode)
        VALUES(?,?,?,?,?)
        ON CONFLICT(binary_path, func_ea) DO UPDATE SET
            func_name   = excluded.func_name,
            created_at  = excluded.created_at,
            pseudocode  = excluded.pseudocode
        """,
        (extractor.binary_path, ea, name, int(time.time()), pseudo_text),
    )
    conn.commit()


def main():
    idaapi.auto_wait()

    db_path = None
    include_library = False
    try:
        if hasattr(idc, 'ARGV') and len(idc.ARGV) >= 2:
            db_path = idc.ARGV[1]
        if hasattr(idc, 'ARGV') and len(idc.ARGV) >= 3:
            include_library = (idc.ARGV[2] == '1')
    except Exception:
        pass

    if not db_path:
        print("[extract_functions] ERROR: no db_path passed in ARGV[1]")
        idaapi.qexit(1)
        return

    os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
    conn = sqlite3.connect(db_path)
    _ensure_schema(conn)

    extractor = FunctionExtractor(skip_library_functions=not include_library)
    count = 0
    for ea in idautils.Functions():
        try:
            _store_function(conn, extractor, ea, include_library)
            count += 1
        except Exception as e:
            print(f"[!] store failed at 0x{ea:X}: {e}")
            continue

    conn.close()
    print(f"[extract_functions] stored {count} functions to {db_path}")
    idaapi.qexit(0)


if __name__ == "__main__":
    main()
