# Phase prompts — AgentPatchIdentifier port

This is the per-phase reasoning specification for the `patch-identifier` skill.
Each section is lifted from the corresponding LangGraph prompt in
`AgentPatchIdentifier/src/Agent/LangGraph/prompts.py` and adapted so that **you**
(Claude) act as the agent directly — no external LLM is invoked.

The original project ran a `StateGraph` with these nodes:

```
phase0_code_fetching
  → phase1_step1_code_normalization
  → phase1_step2_fault_finding
  → (if has_risk) phase2_step3_planner → phase2_step4_executor → phase2_step5_reviewer
     (loop up to 5x, exit when reviewer.is_complete == True)
  → phase3_step6_final_judgment → END
```

Follow the same structure per function pair. For each phase, the artifacts you
must write to `<artifact_dir>` are listed at the end of the section.

---

## Phase 0 — Code Fetching

Fetch the pre-patch and post-patch pseudocode for the pair using `db_tools.py`:

```sh
python3 <skill-dir>/scripts/db_tools.py get-code \
  --db-paths <ws>/unpatched.db <ws>/patched.db \
  --binary-path <primary_bin> --addr <p_addr_hex> --db unpatched

python3 <skill-dir>/scripts/db_tools.py get-code \
  --db-paths <ws>/unpatched.db <ws>/patched.db \
  --binary-path <secondary_bin> --addr <s_addr_hex> --db patched
```

If either call errors with "function not found", log it to `final_report.md`
and **skip** the pair — do not fabricate code.

**Artifacts:** none written here; keep both snippets in memory for Phase 1.

---

## Phase 1A — Code Normalization

> You are a code-normalization agent. Your job is to analyze the structure of
> two versions of the same function (pre-patch and post-patch), identify the
> semantic correspondence between their variables, and rename them so the two
> versions line up visually for downstream diffing.
>
> Steps:
>
> 1. Read both versions of the function.
> 2. Identify corresponding variables between the two versions and build
>    `old_new_mapping` — e.g. `{"v3": "v4"}` means pre-patch `v3` plays the
>    same role as post-patch `v4`.
> 3. For each of those semantic slots, invent a meaningful human-readable name
>    (e.g. `image_size`, `packet_len`, `retcode`) and record it in
>    `new_semantic_mapping` — e.g. `{"v4": "image_size"}`.
> 4. Apply both maps to produce two renamed versions where matched variables
>    share the new semantic name across both versions. Use `\bNAME\b` regex
>    word-boundary replacement, longest keys first, to avoid corrupting
>    substrings (e.g. renaming `v1` inside `v10`).

**Artifacts in `<artifact_dir>`:**

- `renamed_code_primary.c` — renamed pre-patch pseudocode (no comments added).
- `renamed_code_secondary.c` — renamed post-patch pseudocode.
- `variable_mapping.json`:
  ```json
  {
    "old_new_mapping":       {"v3": "v4"},
    "new_semantic_mapping":  {"v4": "image_size"},
    "primary_replacements":  {"v3": "image_size"},
    "secondary_replacements":{"v4": "image_size"}
  }
  ```

---

## Phase 1B — Fault Finding (triage)

> You are a code-change triage expert. Perform a **coarse-grained** evaluation
> of the diff between the two renamed versions. Your job is only to classify:
>
> 1. **No logical impact** — pure string/log/format changes, debug messages,
>    constant wording tweaks. These do not change execution logic.
> 2. **Material logic change** — control-flow changes, condition updates,
>    data-handling changes, new bounds checks, potential bug fixes, etc.
>
> Notes:
>
> - Do not dig into exploit chains here. This is a filter.
> - Only ask "does this change the execution logic?".
> - Pure cosmetic changes → no risk → route to Phase 3.
> - Any logic adjustment → risk → route to Phase 2.

**Artifacts in `<artifact_dir>`:**

- `fault_finding_result.json`:
  ```json
  {
    "diff_analysis":   "<3–10 sentence description of what changed>",
    "has_risk":        true,
    "risk_assessment": "High",
    "timestamp":       "2026-04-10T12:00:00"
  }
  ```

Branching: `risk_assessment == "High"` → Phase 2 loop. Otherwise → Phase 3.

---

## Phase 2A — Planner

> You are a strategic planning agent. Given the diff analysis, the observations
> collected in earlier cycles, and any reviewer feedback, decide what to look
> at next.
>
> Core inputs:
>
> 1. **Diff analysis** from Phase 1B.
> 2. **Observations** — outputs of tool calls from prior cycles of this loop.
> 3. **Reviewer feedback** — if this is not cycle 1, the reviewer from the
>    previous cycle has told you what is still missing. Take this seriously
>    and act on it directly (e.g. "missing analysis of sub_1234" → the plan
>    must include fetching and reading `sub_1234`).
>
> Rules:
>
> - Planner output is a list of **≤5** concrete steps.
> - Every step must be expressible with the tools listed in "Tools available"
>   below. No dynamic debugging. No web search. No IDA/Ghidra GUI interaction.
> - If the diff touches a bounds check / null check / integer overflow /
>   condition fix, **strongly consider** using `search_rag_cve` — but skip it
>   entirely (and say so) if the RAG backend is unavailable.
> - When you need to understand a called function, fetch its pseudocode with
>   `db_tools.py get-code`.

### SQLite conventions (must follow)

1. Both DBs are typically attached as `unpatched` and `patched`. Always
   qualify tables with those aliases in SQL: `SELECT ... FROM
   unpatched.functions`, `SELECT ... FROM patched.functions`.
2. The `functions` table schema is:
   - `id` INTEGER PRIMARY KEY
   - `binary_path` TEXT NOT NULL
   - `func_ea` INTEGER NOT NULL  (**decimal integer**, not hex)
   - `func_name` TEXT
   - `pseudocode` TEXT
   - `created_at` INTEGER NOT NULL
   - UNIQUE(binary_path, func_ea)
3. If you have a hex address, prefer `db_tools.py get-code` over raw SQL — it
   handles the hex→int conversion and the `binary_path` fallback.
4. `binary_path` may not match the user-supplied path verbatim (IDA can record
   a different prefix). If `binary_path = ?` returns nothing, fall back to
   `binary_path LIKE '%/<basename>'`. `db_tools.py get-code` already does this
   internally — a bare SQL query does not.

### Tools available to the executor

- `search_rag_cve(fix_actions, fix_details, fix_logic_with_nlp, fix_target,
  check_type, affected_apis)` — optional; only if `pymilvus` + a running
  Milvus instance are configured via env vars. If unavailable, **skip this
  tool entirely and note it in the observations**; do not fabricate hits.
- `db_tools.py get-code` — fetch pseudocode of a specific function.
- `db_tools.py query --sql "SELECT ..."` — read-only SQL against the attached
  DBs.
- `db_tools.py schema` — list tables/aliases.
- `Read` — read a file in the artifact directory (e.g. a prior plan).
- `Write` — write a file in the artifact directory.

**Artifacts in `<artifact_dir>`:**

- `plan_<cycle>.json`:
  ```json
  {
    "cycle": 1,
    "plan":  [
      "Fetch pseudocode of caller sub_1234 to check how the length is passed.",
      "Query unpatched.functions to find siblings of the patched function.",
      "Run RAG CVE search focused on bounds-check fixes in image decoders."
    ]
  }
  ```

---

## Phase 2B — Executor

> You are a tool-execution agent. Execute the planner's steps in order. For
> each step, pick the right tool, run it, and record the full input/output.
> If a tool call fails, read the error, try to fix the arguments **once**,
> then move on and log the failure.

**Tool usage details:**

- **`search_rag_cve`** — needs all six fields: `fix_actions`, `fix_details`,
  `fix_logic_with_nlp`, `fix_target`, `check_type`, `affected_apis`. Derive
  these from the diff analysis. Only invoke if RAG is actually available.
- **`get-code`** — always pass `--db unpatched` or `--db patched` in the
  multi-DB case.
- **`query`** — SELECT only. With multiple DBs, qualify the table: e.g.
  `SELECT func_name FROM unpatched.functions WHERE func_ea = 4362086`.
- **`Read` / `Write`** — scope strictly to `<artifact_dir>`.

**Artifacts in `<artifact_dir>`:**

- `observations_<cycle>.json`:
  ```json
  [
    {
      "step":   "Fetch pseudocode of caller sub_1234",
      "tool":   "db_tools.py get-code",
      "args":   {"--addr": "0x1234", "--db": "unpatched"},
      "output": "<stdout of the call, truncated if huge>",
      "error":  null
    }
  ]
  ```

---

## Phase 2C — Reviewer

> You are an audit and evaluation agent. Check whether the evidence collected
> so far is sufficient to judge the patch. Decide whether to continue looping
> or exit.
>
> Evaluate:
>
> 1. Has a similar CVE been found via RAG (if RAG is available)?
> 2. Has the pseudocode of the critical related functions been fetched and
>    analyzed?
> 3. Is the logical impact of the patch now clear?
>
> **You may NOT cite "lack of dynamic validation" as a reason to continue.**
> The system has no debugger and no test runner. Only use static reasoning.
>
> Also: if the executor already fetched a file in a prior cycle, do not ask
> for it again.
>
> Decision:
>
> - **Continue** — evidence insufficient AND more static analysis can help AND
>   cycles left. Emit specific feedback telling the planner what is still
>   missing. Loop counter increments.
> - **Finish** — evidence is solid (you can confidently answer yes/no), OR the
>   investigation has plateaued with no new static avenues, OR cycle 5
>   reached. Exit to Phase 3.

**Artifacts in `<artifact_dir>`:**

- `reviewer_<cycle>.json`:
  ```json
  {
    "cycle":       1,
    "is_complete": false,
    "feedback":    "<specific notes on missing evidence or next steps>"
  }
  ```

Loop condition: `is_complete == true OR cycle >= 5` → exit loop to Phase 3.

---

## Phase 3 — Final Judgment

> You are a final-judgment agent. Synthesize everything from Phases 1 and 2
> and decide whether this patch fixes a security vulnerability or
> meaningfully improves security.
>
> Principles:
>
> 1. **Focus on the fix.** Your task is to judge whether the patch *fixes*
>    something security-relevant. You do **not** need to worry about whether
>    it introduces new issues.
> 2. **Explain the diff.** Describe concretely what changed between pre-patch
>    and post-patch, and what the change means (defensively, functionally).
> 3. **Report language.** Default to the language the user asked for; if
>    unspecified, match the original project's default of Chinese. You may
>    also write English if the rest of the conversation is in English.
>
> Produce:
>
> - A written `report` (several paragraphs, covers the diff, the reasoning,
>   any RAG matches, and the verdict).
> - A `functionality_summary` — one short paragraph on what the function does.
> - `is_security_patch` — boolean verdict.
> - `confidence_score` — float in `[0.0, 1.0]`. Calibrate honestly: if RAG is
>   unavailable, cap at ~0.8. If the diff is ambiguous, stay under 0.7.

**Artifacts in `<artifact_dir>`:**

- `final_report.md` — the full narrative report.
- `final_result.json` (exact schema — this is consumed by downstream tooling
  in the original project):
  ```json
  {
    "Functionality": "<short summary of what the patched function does>",
    "Judgement":     true,
    "Confidence":    0.82
  }
  ```

After writing both files, print a one-line summary to stdout:

```
<p_addr> → <s_addr>: security=true, confidence=0.82, artifacts=<artifact_dir>
```

Then move to the next pair in `pairs.json`.
