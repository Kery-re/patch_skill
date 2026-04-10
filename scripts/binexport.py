"""
IDA Pro script — emit a .BinExport file for the currently-loaded binary.

Invoked by preprocess.sh via:
    idat64 -A -P+ -S"binexport.py <out_path> <rename_mode>" <binary>

ARGV[1] = absolute path where the .BinExport file should end up
ARGV[2] = "0" → no rename, "1" → append _pri, "2" → append _sec

The BinExport plugin writes the file next to the input binary by default;
this script moves it to ARGV[1] afterwards.

Ported from AgentPatchIdentifier/src/utils/ida_utils/binexport.py.
"""

import idaapi
import idc
import os
import shutil


def generate_binexport():
    idaapi.auto_wait()

    try:
        output_path = idc.ARGV[1]
        need_rename = int(idc.ARGV[2])
    except Exception as e:
        print(f"[binexport] ERROR: bad ARGV: {e}")
        idaapi.qexit(1)
        return

    input_file = idc.get_input_file_path()
    if not input_file:
        print("[binexport] ERROR: cannot resolve input file path")
        idaapi.qexit(1)
        return

    if need_rename == 0:
        tmp_filename = input_file + ".BinExport"
    elif need_rename == 1:
        tmp_filename = input_file + "_pri.BinExport"
    else:
        tmp_filename = input_file + "_sec.BinExport"

    print(f"[binexport] generating: {tmp_filename}")

    try:
        # The BinExport plugin exposes BinExportBinary(path) as an IDC expression.
        idaapi.ida_expr.eval_idc_expr(
            None, idaapi.BADADDR, f'BinExportBinary("{tmp_filename}")'
        )
        if not os.path.exists(tmp_filename):
            print(f"[binexport] ERROR: BinExport plugin did not produce {tmp_filename}")
            idaapi.qexit(1)
            return

        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        if os.path.abspath(tmp_filename) != os.path.abspath(output_path):
            shutil.move(tmp_filename, output_path)
        print(f"[binexport] wrote {output_path}")
        idaapi.qexit(0)
    except Exception as e:
        print(f"[binexport] ERROR: {e}")
        print("        Make sure the BinExport IDA plugin is installed.")
        idaapi.qexit(1)


generate_binexport()
