---
name: patch-identifier
description: Identify whether a binary patch is a security fix by diffing two binaries with IDA Pro + BinDiff and running a multi-phase static analysis on each changed function pair. Use when the user asks to analyze a patch, compare two binaries, decide if a diff is a security fix, or replicate the AgentPatchIdentifier workflow. Requires IDA Pro (idat64) and BinDiff installed locally.
---

# Patch Identifier

Decide whether the diff between a pre-patch binary and a post-patch binary contains a **security fix**, by combining deterministic preprocessing (IDA Pro → pseudocode DB, BinExport → BinDiff matched-function pairs) with a multi-phase static reasoning loop that **you** (Claude) execute directly for every changed function pair.

This is a port of the `AgentPatchIdentifier` LangGraph workflow. The deterministic steps run as scripts; the agent phases (code normalization, fault-finding triage, plan/execute/review loop, final judgment) are carried out by you, using Read/Write/Bash and the bundled `db_tools.py` CLI.

## When to use

Invoke this skill when the user asks any of:
- "Is this patch a security fix?" / "Analyze the patch between binary A and binary B."
- "Diff these two binaries with BinDiff and tell me which functions changed."
- "Run the AgentPatchIdentifier workflow on …"
- "Compare pre-patch and post-patch pseudocode at address 0x…"

## Prerequisites (check once, bail early)

Before starting, verify the environment has everything needed. If any check fails, **stop and report it** — do not attempt workarounds silently.

```sh
command -v idat64   # IDA Pro headless (from config.idaw_path in original project)
command -v bindiff  # BinDiff CLI
python3 -c "import sqlite3"  # stdlib, always present
```

Optional (only needed if you want to mimic the original `search_rag_cve` tool):
- `pymilvus`, a running Milvus instance, and SiliconFlow embedding credentials. These are **not** required — skip RAG entirely if unavailable and document the gap in the final report.

Required inputs from the user (ask with AskUserQuestion if missing):
1. **Pre-patch binary** (`primary_bin`) — absolute path.
2. **Post-patch binary** (`secondary_bin`) — absolute path.
3. **Workspace** — where artifacts go. Default: `./patch-identifier-workspace/<job_name>/`.
4. **Target functions** (optional) — list of primary-side addresses (hex) or function names to restrict the analysis to. If omitted, analyze every diffed pair BinDiff reports.

## Workflow

The run is split into **Preprocessing** (scripts) and **Per-pair Analysis** (you, looping over function pairs).

### Phase P — Preprocessing

Run `scripts/preprocess.sh` — it owns the entire deterministic pipeline and is idempotent (skips work whose output already exists).

```sh
bash <skill-dir>/scripts/preprocess.sh \
     --primary  <absolute/path/to/pre-patch/binary> \
     --secondary <absolute/path/to/post-patch/binary> \
     --workspace <absolute/path/to/workspace> \
     [--idat /opt/idapro-8.3/idat64] \
     [--bindiff /usr/bin/bindiff]
```

What it does, in order:
1. **IDA extraction (parallel, 2 workers):** runs `idat64 -A -S scripts/extract_functions.py` twice to build `unpatched.db` and `patched.db` — SQLite with one table `functions(id, binary_path, func_ea, func_name, pseudocode, created_at)`.
2. **BinExport:** runs `idat64` with `scripts/binexport.py` on each binary to produce `<name>.BinExport` files (renamed with `_pri`/`_sec` suffixes when the two binaries share a filename).
3. **BinDiff:** runs `bindiff --primary=... --secondary=... --output_dir=<workspace>` to produce `<primary>_vs_<secondary>.BinDiff`.
4. **Extract changed pairs:** runs `scripts/extract_pairs.py <bindiff_file>` to emit `pairs.json` — the list of matched-but-different function pairs, each entry `{primary_addr_hex, secondary_addr_hex, primary_name, secondary_name, similarity, confidence}`.

After `preprocess.sh` completes, the workspace contains:
```
<workspace>/
├── unpatched.db              # pseudocode of pre-patch binary
├── patched.db                # pseudocode of post-patch binary
├── binexport/
│   ├── <primary>.BinExport
│   └── <secondary>.BinExport
├── <primary>_vs_<secondary>.BinDiff
└── pairs.json                # list of function pairs to analyze
```

If `pairs.json` is empty, BinDiff found no changed matched pairs — surface this to the user and stop. (The original project has a fallback that brute-force diffs pseudocode; the skill omits it to keep scope tight. Mention this in the report if it matters.)

### Filter to target functions

If the user provided `target_functions` or `target_func_names`, filter `pairs.json` now:

```sh
python3 <skill-dir>/scripts/extract_pairs.py \
     --bindiff <workspace>/<...>.BinDiff \
     --filter-primary-addr 0x808c060 \
     --filter-primary-name process_frame \
     > <workspace>/pairs.json
```

Report how many pairs survived the filter before starting the per-pair loop.

### Per-pair analysis loop

For each entry in `pairs.json`, create an artifact subdirectory and run the six-phase agent loop. **You do the reasoning — no external LLM is called.** Use `scripts/db_tools.py` for all database access; it enforces the same ATTACH-alias semantics as the original `tools.py`.

```
<workspace>/<p_addr_hex>_<s_addr_hex>/agent_output/
├── renamed_code_primary.c
├── renamed_code_secondary.c
├── variable_mapping.json
├── fault_finding_result.json
├── plan_<cycle>.json          # one per Phase 2 loop
├── observations_<cycle>.json
├── reviewer_<cycle>.json
├── final_result.json
└── final_report.md
```

The detailed per-phase instructions — including the exact prompts the original LangGraph nodes used — are in [references/phase_prompts.md](references/phase_prompts.md). Read that file once at the start of the loop and keep the guidance in mind. The short version:

**Phase 0 — Code fetching.** For each address, call:
```sh
python3 <skill-dir>/scripts/db_tools.py get-code \
     --db-paths <workspace>/unpatched.db <workspace>/patched.db \
     --binary-path <primary_bin> --addr <p_addr_hex> --db unpatched

python3 <skill-dir>/scripts/db_tools.py get-code \
     --db-paths <workspace>/unpatched.db <workspace>/patched.db \
     --binary-path <secondary_bin> --addr <s_addr_hex> --db patched
```
If either call returns "Function not found", log it to `final_report.md` and skip the pair.

**Phase 1A — Code normalization.** Read both functions. Build two mappings:
- `old_new_mapping`: pre-patch variable → post-patch variable (same semantic slot in each version).
- `new_semantic_mapping`: post-patch variable → human-readable name (e.g. `v4` → `image_size`).

Apply both to produce `renamed_code_primary.c` and `renamed_code_secondary.c` where matched variables share the new semantic name across both versions. Use `\bNAME\b` word-boundary replacement, longest key first, to avoid substring bugs. Save `variable_mapping.json` with both maps.

**Phase 1B — Fault finding (triage).** Compare the renamed versions. Decide coarse-grained whether the diff is:
- **Low risk** — string/log/format-only change, no execution-logic impact. → skip to Phase 3.
- **High risk** — control flow, condition, data handling, bounds check, etc. → continue to Phase 2.

Write `fault_finding_result.json` with `{"diff_analysis": "...", "has_risk": bool, "risk_assessment": "High|Low"}`.

**Phase 2 — Plan → Execute → Review loop** (only if High risk). Max 5 cycles.

- **Planner:** based on diff_analysis + prior observations + any reviewer feedback, produce ≤5 concrete next steps. Each step MUST be expressible using the tools available:
  - `db_tools.py get-code` — fetch pseudocode of a related callee/caller.
  - `db_tools.py schema` — inspect DB schema.
  - `db_tools.py query '<SELECT …>'` — read-only SQL. When multiple DBs are attached use `unpatched.functions` / `patched.functions` aliases.
  - `Read` / `Write` — read or write files inside the artifact directory.
  - `search_rag_cve` (OPTIONAL; only if `pymilvus` + Milvus are available and the `RAG_CVE_*` env vars are set — see [references/phase_prompts.md](references/phase_prompts.md)). Do NOT invent results if unavailable.

  Forbidden planner outputs (match the original project's rules): no dynamic debugging, no web search, no IDA/Ghidra GUI interaction. Write each cycle's plan to `plan_<cycle>.json`.

- **Executor:** carry out each plan step. Capture every tool call and its output into `observations_<cycle>.json` as a list of `{step, tool, args, output}` records. If a tool fails, log the error and try to fix the args once before giving up on that step.

- **Reviewer:** assess whether the collected evidence is sufficient to judge the patch. Decide `is_complete`. Write `reviewer_<cycle>.json` with `{is_complete: bool, feedback: "..."}`. If not complete AND cycle < 5, loop back to Planner (feed feedback in). Otherwise, exit to Phase 3.

  **Important:** the original Reviewer prompt explicitly forbids citing "lack of dynamic validation" as a reason to continue — static analysis only.

**Phase 3 — Final judgment.** Read everything collected so far. Produce:
- `final_report.md` — a written analysis, in the user's requested language (default Chinese; match the original project's `report_language` default).
- `final_result.json` with the exact schema:
  ```json
  {
    "Functionality": "<short summary of what the patched function does>",
    "Judgement": true,
    "Confidence": 0.0
  }
  ```
  `Judgement` is `true` iff you believe the patch fixes a security vulnerability or materially improves security. `Confidence` is a float in `[0.0, 1.0]`.

Print a one-line summary of the verdict to the user (`<p_addr>→<s_addr>: security=True/False, conf=0.87`) before moving to the next pair.

### End of run

After the loop, print a terse summary table to the user: pair address → is_security_patch → confidence → artifact path. Do not re-paste the long reports.

## Notes and gotchas

- **`func_ea` is a decimal integer** in the DB, not hex. `db_tools.py get-code` handles the conversion; always pass a hex string with `0x` prefix.
- **`binary_path` prefix mismatch.** If IDA ran from a different working directory, the recorded `binary_path` may not match the input exactly. `db_tools.py get-code` falls back to `LIKE '%/<basename>'` automatically — don't try to defeat this from SQL.
- **Variable renaming bugs.** Always use `\bNAME\b` regex and replace longest names first. A naive `.replace()` will corrupt `v1` inside `v10`.
- **RAG CVE search is optional.** If you don't have Milvus, just skip it. Never fabricate RAG hits. Document the absence in the final report so the confidence score reflects it.
- **Don't pollute `pairs.json`** — if the user filters by target, write the filtered list to a separate file like `pairs.filtered.json` and drive the loop from that.
- **Max 5 Phase-2 cycles per pair.** Match the `recursion_limit=50` / `loop_count >= 5` logic in the original graph.
- **The skill does not replace IDA or BinDiff.** It wraps them. If either tool is missing, fail loudly.

## Summary of bundled files

- `scripts/preprocess.sh` — deterministic preprocessing pipeline (IDA extract + BinExport + BinDiff + pair extraction).
- `scripts/extract_functions.py` — IDA script run by `idat64` to dump pseudocode of every user function into SQLite. Port of `src/IDA_part/extract_functions.py`.
- `scripts/binexport.py` — IDA script to emit `.BinExport` files via the BinDiff plugin. Port of `src/utils/ida_utils/binexport.py`.
- `scripts/extract_pairs.py` — reads a `.BinDiff` SQLite file and emits matched-but-different function pairs as JSON, with optional primary-address / function-name filtering.
- `scripts/db_tools.py` — CLI mirroring the original `tools.py` (`schema`, `query`, `get-code`). Attaches multiple DBs with `unpatched` / `patched` aliases.
- `references/phase_prompts.md` — full phase prompts (code normalization, fault finding, planner, executor, reviewer, final judgment) lifted from the original LangGraph project. Use these as the reasoning specification for each phase.
