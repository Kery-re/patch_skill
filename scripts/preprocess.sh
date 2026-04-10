#!/usr/bin/env bash
# Deterministic preprocessing for the patch-identifier skill.
#
# Runs in order:
#   1. IDA Pro (idat64) headless to extract pseudocode of every user function
#      into per-binary SQLite DBs (unpatched.db, patched.db).
#   2. IDA Pro again to emit .BinExport files via the BinExport plugin.
#   3. bindiff to compare the two .BinExport files.
#   4. extract_pairs.py to emit pairs.json (matched but different function pairs).
#
# All steps are idempotent — if their outputs already exist, they are skipped.
#
# Usage:
#   preprocess.sh --primary <PATH> --secondary <PATH> --workspace <PATH>
#                 [--idat /opt/idapro-8.3/idat64] [--bindiff /usr/bin/bindiff]
#                 [--include-library]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

IDAT="${PATCH_IDENTIFIER_IDAT:-/opt/idapro-8.3/idat64}"
BINDIFF="${PATCH_IDENTIFIER_BINDIFF:-/usr/bin/bindiff}"
PRIMARY=""
SECONDARY=""
WORKSPACE=""
INCLUDE_LIB=0

die() { echo "[preprocess.sh] ERROR: $*" >&2; exit 1; }
info() { echo "[preprocess.sh] $*"; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --primary)        PRIMARY="$2"; shift 2 ;;
        --secondary)      SECONDARY="$2"; shift 2 ;;
        --workspace)      WORKSPACE="$2"; shift 2 ;;
        --idat)           IDAT="$2"; shift 2 ;;
        --bindiff)        BINDIFF="$2"; shift 2 ;;
        --include-library) INCLUDE_LIB=1; shift ;;
        -h|--help)
            sed -n '1,/^set -euo/p' "$0" | sed 's/^# \{0,1\}//;/^set -euo/d'
            exit 0 ;;
        *)
            die "unknown argument: $1" ;;
    esac
done

[[ -n "$PRIMARY"   ]] || die "--primary is required"
[[ -n "$SECONDARY" ]] || die "--secondary is required"
[[ -n "$WORKSPACE" ]] || die "--workspace is required"
[[ -f "$PRIMARY"   ]] || die "primary binary not found: $PRIMARY"
[[ -f "$SECONDARY" ]] || die "secondary binary not found: $SECONDARY"
command -v "$IDAT"   >/dev/null 2>&1 || [[ -x "$IDAT"    ]] || die "idat64 not found at $IDAT (set --idat or PATCH_IDENTIFIER_IDAT)"
command -v "$BINDIFF" >/dev/null 2>&1 || [[ -x "$BINDIFF" ]] || die "bindiff not found at $BINDIFF (set --bindiff or PATCH_IDENTIFIER_BINDIFF)"

PRIMARY="$(readlink -f "$PRIMARY")"
SECONDARY="$(readlink -f "$SECONDARY")"
mkdir -p "$WORKSPACE" "$WORKSPACE/binexport"
WORKSPACE="$(readlink -f "$WORKSPACE")"

UNPATCHED_DB="$WORKSPACE/unpatched.db"
PATCHED_DB="$WORKSPACE/patched.db"

EXTRACT_SCRIPT="$SCRIPT_DIR/extract_functions.py"
BINEXPORT_SCRIPT="$SCRIPT_DIR/binexport.py"
[[ -f "$EXTRACT_SCRIPT"   ]] || die "missing bundled script: $EXTRACT_SCRIPT"
[[ -f "$BINEXPORT_SCRIPT" ]] || die "missing bundled script: $BINEXPORT_SCRIPT"

# -----------------------------------------------------------------------------
# Step 1: IDA pseudocode extraction → unpatched.db / patched.db (parallel).
# -----------------------------------------------------------------------------
run_ida_extract() {
    local binary="$1" db="$2" tag="$3"
    if [[ -s "$db" ]]; then
        info "[$tag] db already exists, skipping extract: $db"
        return 0
    fi
    local lib_flag=""
    if [[ "$INCLUDE_LIB" == "1" ]]; then lib_flag=" 1"; fi
    local log="$WORKSPACE/ida_${tag}.log"
    info "[$tag] extracting pseudocode → $db"
    "$IDAT" -A -P+ \
        -S"$EXTRACT_SCRIPT $db$lib_flag" \
        -L"$log" \
        "$binary"
    [[ -s "$db" ]] || die "[$tag] IDA extract produced empty DB, see $log"
}

info "Step 1: IDA pseudocode extraction (parallel)"
run_ida_extract "$PRIMARY"   "$UNPATCHED_DB" "unpatched" &
PID1=$!
run_ida_extract "$SECONDARY" "$PATCHED_DB"   "patched"   &
PID2=$!
wait "$PID1" || die "unpatched extract failed"
wait "$PID2" || die "patched extract failed"

# -----------------------------------------------------------------------------
# Step 2: BinExport generation (parallel).
# -----------------------------------------------------------------------------
run_binexport() {
    local binary="$1" rename_mode="$2" tag="$3"
    local basename suffix out
    basename="$(basename "$binary")"
    case "$rename_mode" in
        0) suffix="" ;;
        1) suffix="_pri" ;;
        2) suffix="_sec" ;;
    esac
    out="$WORKSPACE/binexport/${basename}${suffix}.BinExport"
    if [[ -s "$out" ]]; then
        info "[$tag] BinExport already exists, skipping: $out"
        echo "$out"
        return 0
    fi
    local log="$WORKSPACE/ida_binexport_${tag}.log"
    info "[$tag] generating BinExport → $out"
    "$IDAT" -A -P+ \
        -S"$BINEXPORT_SCRIPT $out $rename_mode" \
        -L"$log" \
        "$binary" >/dev/null
    [[ -s "$out" ]] || die "[$tag] BinExport not produced, see $log"
    echo "$out"
}

info "Step 2: BinExport generation"
# If basenames collide, use _pri / _sec. Otherwise use 0 (no rename).
if [[ "$(basename "$PRIMARY")" == "$(basename "$SECONDARY")" ]]; then
    PRI_MODE=1
    SEC_MODE=2
else
    PRI_MODE=0
    SEC_MODE=0
fi

PRIMARY_BE=""
SECONDARY_BE=""
run_binexport "$PRIMARY"   "$PRI_MODE" "primary"   > "$WORKSPACE/.be_primary.out" &
PID1=$!
run_binexport "$SECONDARY" "$SEC_MODE" "secondary" > "$WORKSPACE/.be_secondary.out" &
PID2=$!
wait "$PID1" || die "primary BinExport failed"
wait "$PID2" || die "secondary BinExport failed"
PRIMARY_BE="$(cat "$WORKSPACE/.be_primary.out")"
SECONDARY_BE="$(cat "$WORKSPACE/.be_secondary.out")"
rm -f "$WORKSPACE/.be_primary.out" "$WORKSPACE/.be_secondary.out"

# -----------------------------------------------------------------------------
# Step 3: BinDiff.
# -----------------------------------------------------------------------------
info "Step 3: BinDiff"
PRI_STEM="$(basename "$PRIMARY_BE" .BinExport)"
SEC_STEM="$(basename "$SECONDARY_BE" .BinExport)"
BINDIFF_OUT="$WORKSPACE/${PRI_STEM}_vs_${SEC_STEM}.BinDiff"
if [[ -s "$BINDIFF_OUT" ]]; then
    info "BinDiff file already exists, skipping: $BINDIFF_OUT"
else
    "$BINDIFF" \
        --primary="$PRIMARY_BE" \
        --secondary="$SECONDARY_BE" \
        --output_dir="$WORKSPACE"
    [[ -s "$BINDIFF_OUT" ]] || die "BinDiff did not produce $BINDIFF_OUT"
fi

# -----------------------------------------------------------------------------
# Step 4: Extract changed function pairs.
# -----------------------------------------------------------------------------
info "Step 4: extracting diffed function pairs"
python3 "$SCRIPT_DIR/extract_pairs.py" \
    --bindiff "$BINDIFF_OUT" \
    --output "$WORKSPACE/pairs.json"

NUM_PAIRS="$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))))' "$WORKSPACE/pairs.json")"
info "Found $NUM_PAIRS matched-but-different function pairs"

cat <<EOF

Preprocessing complete.
Workspace   : $WORKSPACE
unpatched.db: $UNPATCHED_DB
patched.db  : $PATCHED_DB
bindiff     : $BINDIFF_OUT
pairs.json  : $WORKSPACE/pairs.json  ($NUM_PAIRS pairs)
EOF
