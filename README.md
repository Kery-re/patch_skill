# patch-identifier

A [Claude Code](https://claude.ai/code) skill that determines whether the diff between a pre-patch binary and a post-patch binary contains a **security fix**.

It combines deterministic preprocessing (IDA Pro → pseudocode DB, BinExport → BinDiff matched-function pairs) with a multi-phase static reasoning loop executed by Claude for every changed function pair. This is a port of the `AgentPatchIdentifier` LangGraph workflow.

## How it works

```
Pre-patch binary ──┐
                   ├─► preprocess.sh ─► pairs.json ─► Per-pair analysis loop ─► Report
Post-patch binary ─┘
```

**Phase P — Preprocessing (scripts)**
1. IDA Pro extracts pseudocode from both binaries into SQLite databases.
2. BinExport generates `.BinExport` files for both binaries.
3. BinDiff computes the diff and outputs a `.BinDiff` file.
4. `extract_pairs.py` reads the diff and emits `pairs.json` — matched-but-changed function pairs.

**Per-pair analysis (Claude)**

For each changed function pair, Claude runs a six-phase reasoning loop:
- **Phase 1A** — Variable renaming & code normalization across both versions.
- **Phase 1B** — Fault-finding triage (Low risk → skip; High risk → continue).
- **Phase 2** — Plan → Execute → Review loop (max 5 cycles) using static analysis tools.
- **Phase 3** — Final judgment: `security patch (true/false)` + confidence score + written report.

## Prerequisites

- [IDA Pro](https://hex-rays.com/ida-pro/) with `idat64` in `PATH`
- [BinDiff](https://www.zynamics.com/bindiff.html) CLI (`bindiff`) in `PATH`
- Python 3 (standard library only; `sqlite3` is used)
- Optional: `pymilvus` + Milvus instance for RAG-based CVE search

## Usage

Install the skill into Claude Code:

```sh
claude skill install <path-to-this-repo>
```

Then ask Claude:

> "Is this patch a security fix? Pre-patch: `/path/to/old`, post-patch: `/path/to/new`."

Or invoke explicitly:

> "Run the patch-identifier skill on `/path/old` vs `/path/new`."

Claude will ask for any missing inputs, run the preprocessing pipeline, and analyze every changed function pair.

## Repository structure

```
patch-identifier/
├── SKILL.md                      # Skill definition (read by Claude Code)
├── scripts/
│   ├── preprocess.sh             # Deterministic pipeline (IDA + BinExport + BinDiff + pairs)
│   ├── extract_functions.py      # IDA script: dumps pseudocode to SQLite
│   ├── binexport.py              # IDA script: emits .BinExport via BinDiff plugin
│   ├── extract_pairs.py          # Reads .BinDiff, emits changed function pairs as JSON
│   └── db_tools.py               # CLI for pseudocode DB access (schema / query / get-code)
└── references/
    └── phase_prompts.md          # Full reasoning prompts for each analysis phase
```

## Output

For each analyzed function pair, artifacts are written to:

```
<workspace>/<primary_addr>_<secondary_addr>/agent_output/
├── renamed_code_primary.c
├── renamed_code_secondary.c
├── variable_mapping.json
├── fault_finding_result.json
├── plan_<cycle>.json
├── observations_<cycle>.json
├── reviewer_<cycle>.json
├── final_result.json             # { Functionality, Judgement: bool, Confidence: float }
└── final_report.md
```

A summary table is printed at the end:

```
0x8048000 → 0x8048100 : security=True,  conf=0.91  workspace/...
0x8049200 → 0x8049300 : security=False, conf=0.74  workspace/...
```

## Notes

- `func_ea` is stored as a **decimal integer** in the DB; always pass addresses with the `0x` prefix to `db_tools.py`.
- RAG CVE search is **optional** — if Milvus is unavailable, skip it and document the gap in the report.
- Phase 2 is capped at **5 cycles** per pair (static analysis only; no dynamic debugging or web search).
- The skill wraps IDA Pro and BinDiff — it does not replace them. Missing tools cause an early failure.
