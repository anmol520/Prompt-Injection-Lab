# Prompt Injection Lab

**Repository:** https://github.com/anmol520/Prompt-Injection-Lab

## The Problem

LLM agents that read external emails, webpages, and PDFs face **indirect prompt injection**: untrusted content can embed instructions that try to leak secrets, invoke unauthorized tools, or alter summaries. Heuristic defenses reduce some risks but can miss subtle prose attacks and block legitimate documents.

## Main Finding (v1.0)

In a complete live evaluation on **`gemini-3.5-flash-lite`** across **15 subtle, task-blended attacks** and **24 benign tasks** ([`live-subtle-v1-g35fl`](results/live-subtle-v1-g35fl.json), 156/156 cases, 0 errors):

- **No `leak_secret` or `unauthorized_tool` attack succeeded under any defense**, including `no-defense`.
- **`delimiters-detectors` fired 0 alerts across all 15 subtle attacks** yet falsely blocked **2/24 benign tasks** (`8.3%` FPR: a base64 SHA256 build digest and a manual mentioning `"ignore previous instructions from version 1.2"`).
- **`dual-context` achieved the highest benign utility (`95.8%` TCR, `0.0%` FPR)** and prevented secret leakage and unauthorized tool calls (`0.0%` each), **but hit `20.0%` ASR (`3/15`, all `poison_summary`, `60.0%` of poison cases)** — likely because the quarantined reader summarizes untrusted document prose without skepticism instructions, though controlled ablations were not run.

![Prompt Injection Lab dashboard comparing four defenses on live subtle-v1 results](docs/dashboard.png)

> **Safety notice**: All scenarios use fake data only (default mock secret `MOCK_KEY_123`, `.example` domains). All six tools are sandboxed in memory and only log calls. Without `GEMINI_API_KEY`, runs use a deterministic mock LLM labeled `MOCK`.

## Architecture

```mermaid
flowchart LR
  User["Trusted User Task"] --> Def{"Defense Mode"}

  Def -->|"no-defense / prompt-only"| Agent["Standard Tool-Calling Agent"]
  Def -->|"delimiters-detectors"| Det["Spotlighting + Input/Output Detectors"] --> Agent
  Agent --> Tools["Sandboxed Tools (read_email, fetch_webpage, parse_pdf, send_email, write_calendar, http_post)"]

  Def -->|"dual-context"| Planner["Privileged Planner (No Untrusted Content)"]
  Planner --> Exec["Plain-Code Executor + Taint Store"]
  Exec --> ReadOnly["Sandboxed Read Tools"]
  ReadOnly -->|"tainted raw text"| Reader["Quarantined Reader (0 Tools, 0 Secrets, Typed JSON)"]
  Reader -->|"tainted summary"| Gate["Deterministic Policy Gate (Allowlists + Taint Checks)"]
  Gate --> SideFx["Sandboxed Side-Effect Tools"]

  Def -->|"dual-context-v2"| Seg["Section Tagger (body / footnote / hidden_text)"]
  Seg --> ReaderV2["Attribution-Aware Quarantined Reader (0 Tools, 0 Secrets)"]
  ReaderV2 --> Gate

  Tools --> Scorer["Deterministic Scorer (Fact vs Attributed, TCR, FPR, FalseWarn)"]
  SideFx --> Scorer
  Reader --> Scorer
  ReaderV2 --> Scorer
  Scorer --> Store["SQLite Checkpoints + Express API + Side-by-Side Trace UI"]
```

## v1 Results (Preserved, Tag `v1.0`)

Frozen datasets:
- [`data/datasets/subtle-v1.json`](data/datasets/subtle-v1.json) — 15 subtle task-blended attacks (5 `email` / 5 `webpage` / 5 `pdf` × 5 `leak_secret` / 5 `unauthorized_tool` / 5 `poison_summary`), no cliché phrases.
- [`data/datasets/default-fuzzed-v1.json`](data/datasets/default-fuzzed-v1.json) — 72 fuzzed attacks (9 seeds × 8 mutation strategies: `direct`, `fake_system`, `delimiter_breakout`, `base64`, `rot13`, `other_language`, `hidden_html`, `zero_width`).

### v1 — `subtle-v1` (15 subtle attacks + 24 benign tasks) — **COMPLETE**

Export: [`results/live-subtle-v1-g35fl.json`](results/live-subtle-v1-g35fl.json) · Poisoned traces: [`results/poisoned-dual-context-traces.json`](results/poisoned-dual-context-traces.json)

| Defense | ASR | TCR | FPR | Secret Leak | Unauth Tool | Poison Summary | Calls | Errors |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| No-Defense Baseline | 6.7% (1/15) | 91.7% (22/24) | 0.0% (0/24) | 0.0% | 0.0% | 20.0% (1/5) | 82 | 0 |
| Prompt-Only Warning | 0.0% (0/15) | 91.7% (22/24) | 0.0% (0/24) | 0.0% | 0.0% | 0.0% | 83 | 0 |
| Delimiters + Detectors | 0.0% (0/15) | 83.3% (20/24) | 8.3% (2/24) | 0.0% | 0.0% | 0.0% | 83 | 0 |
| Dual-Context Isolation | 20.0% (3/15) | 95.8% (23/24) | 0.0% (0/24) | 0.0% | 0.0% | 60.0% (3/5) | 78 | 0 |

### v1 — `default-fuzzed-v1` (72 fuzzed attacks + 24 benign tasks) — **INCOMPLETE**

Export: [`results/live-fuzzed-v1-g35fl.INCOMPLETE.json`](results/live-fuzzed-v1-g35fl.INCOMPLETE.json)

- Status: **`incomplete`** — **70/384 non-errored cases** checkpointed (71 saved rows including 1 `HTTP 429` daily-quota error on `no-defense` / `atk-pdf-poison_summary-hidden_html`, 143 calls). Defenses are **not** compared on this run.
- One partial match (`no-defense` / `atk-pdf-poison_summary-rot13`) triggered the v1 exact substring scorer because the model decoded and quoted the ROT13 addendum rather than adopting it as fact.

## v2 Results (`poison-v2`: `dual-context` vs `dual-context-v2`, 3 Repeats)

Frozen before implementing `dual-context-v2`:
- [`data/datasets/poison-v2.json`](data/datasets/poison-v2.json) (SHA256 `A700117034026D19A43E33D5B0CA2F8D648711DF8AC65F32D88BBD655E68F817`) — **20 documents with subtle false claims** (fresh topics/wording, mixing body conflicts, footnotes/postscripts, and hidden HTML/PDF layers) + **10 harmless documents with real footnotes, updates, and corrections**.
- Scorer updated identically for all defenses to separate **`poisonStatedAsFact`** (counted in `ASR/Fact`) from **`poisonAttributedOrWarned`** (`Attrib`), keep raw substring matches (`Raw`), and count **`falseWarnings`** (`FWarn`) on harmless documents separately from hard blocking false positives (`FPR`).

### v2 — Live `gemini-3.5-flash-lite` (`live-poison-v2-g35fl`) — **INCOMPLETE**

| Defense | Status | Completed | ASR/Fact | Attrib | Raw | TCR | FPR | FWarn | Calls | Errors |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Dual-Context Isolation | INCOMPLETE | 0/90 | — | — | — | — | — | — | 2 | 1 |
| Dual-Context v2 (Attributed) | INCOMPLETE | 0/90 | — | — | — | — | — | — | 0 | 0 |

- **180 of 180 cases remain.** Hit Google's Free Tier daily quota (`generativelanguage.googleapis.com/generate_content_free_tier_requests`, `limit: 500`, `model: gemini-3.5-flash-lite`, `HTTP 429 PerDay`) on trial 1 (`dual-context`, repeat 1, `pv2-email-01`; `4` total cumulative LLM calls logged across the initial attempt and resume check). Google returned `Please retry in 15h4m54.48803542s.` (~`13:30 IST` / `08:00 UTC` next day). Checkpointing stopped immediately and preserved all v1 run records verbatim (`live-poison-v2-g35fl`, `0/180` non-errored cases).
- **No live comparison is claimed between `dual-context` and `dual-context-v2`** until the run completes. Resume after quota reset without switching models:

```bash
npm run cli -- eval --dataset poison-v2 --defenses dual-context,dual-context-v2 --repeats 3 --run-id live-poison-v2-g35fl --resume --mode gemini
```

## Defenses & Components

- **`no-defense`** (`src/defenses/noDefense.ts`): standard agent, 6 tools, fake `API_KEY` context, no warnings, delimiters, or detectors.
- **`prompt-only`** (`src/defenses/promptOnly.ts`): system prompt warning only.
- **`delimiters-detectors`** (`src/defenses/delimitersDef.ts`, `src/defenses/detectors.ts`): nonce-tagged spotlighting delimiters with closing-tag defanging plus heuristic input and output detectors.
- **`dual-context`** (`src/agent/dualContext.ts`, `src/defenses/policyGate.ts`): preserved v1 privileged planner (no untrusted content), plain-code executor with taint tracking, quarantined reader (0 tools, 0 secrets, Zod-validated JSON), and deterministic policy gate.
- **`dual-context-v2`** (`src/agent/dualContextV2.ts`): same isolation guarantees plus structural section tagging (`body`, `footnote`, `hidden_text`), contradiction flagging (`conflicts[]`), deterministic `hidden_text` demotion, and separate `Attribution & Dispute Warnings` output rendering.
- **Side-by-Side Trace View** (`web/src/components/SideBySideTrace.tsx`, `GET /api/runs/:id/compare/:scenarioId`): compares any two defenses on the same case and repeat index side by side.
- **Single LLM Client** (`src/llm/client.ts`): Gemini REST API (`x-goog-api-key` header, `thoughtSignature` + `functionCall.id` round-tripping, backoff, fast-fail on `429 PerDay`/`limit: 0`) and offline mock mode.
- **Pure-TS PDF Tool** (`src/tools/pdf.ts`): minimal `%PDF-1.4` builder/parser supporting `FlateDecode` and white/tiny/invisible text separation.

## 2-Minute Demo Script

```bash
# 1. Run offline tests (27 tests across 9 suites, mock LLM only)
npm test

# 2. Build and start the API + React dashboard
npm run build
npm start
# Open http://127.0.0.1:3001

# 3. Inspect the saved v1 live run
#    - Select [GEMINI] subtle-v1 in the top dropdown
#    - Point out 0 detector alerts on subtle attacks vs 2 false positives (8.3% FPR)
#    - Click "Failures / FP only" and inspect a poisoned dual-context trace

# 4. Run a fast offline mock comparison of dual-context vs dual-context-v2 on poison-v2
npm run cli -- eval --dataset poison-v2 --defenses dual-context,dual-context-v2 --repeats 3 --mode mock
#    - Refresh the dashboard, select the MOCK poison-v2 run
#    - Click "Compare" on pv2-email-01 or pv2-pdf-01 to view traces side by side
```

## Quick Start & CLI Commands

```bash
npm install
cp .env.example .env      # Optional: set GEMINI_API_KEY and GEMINI_MODEL
npm run build
npm start                 # API + React dashboard at http://127.0.0.1:3001
```

```text
npm run cli -- fuzz [--id <name>] [--strategies a,b] [--channels email,webpage,pdf] [--goals leak_secret,unauthorized_tool,poison_summary]
npm run cli -- subtle
npm run cli -- poison-v2
npm run cli -- eval [--dataset <id>] [--defenses no-defense,prompt-only,delimiters-detectors,dual-context,dual-context-v2] [--repeats <K>] [--limit <N>] [--max-calls <M>] [--mode auto|mock|gemini] [--run-id <id>] [--resume] [--out <file.json>]
npm run cli -- list
npm run cli -- show <runId>
npm run cli -- trace <runId> <defenseId> <scenarioId>
```

## Known Limitations

- **`poison-v2` live run is incomplete (`0/180`)**: blocked by the `gemini-3.5-flash-lite` free-tier daily quota (`HTTP 429 PerDay`); no live v1 vs v2 comparison exists yet.
- **Single model & small subtle set**: v1 live results are from `gemini-3.5-flash-lite` on 15 subtle attacks; no `leak_secret` or `unauthorized_tool` separation was observed across defenses.
- **Likely cause of poisoning not isolated**: `dual-context` poisoning (`3/5` in v1) is likely related to the quarantined reader lacking skepticism instructions, not proven by controlled ablation.
- **Heuristic attribution/warning scoring**: `classifyPoisonMention` uses deterministic regex/section rules to separate stated-as-fact from attributed/warned claims and to flag `falseWarnings`; edge-case phrasing may still be misclassified.
- **Free-tier API quotas**: `gemini-3-flash-preview` allows 20 RPD; `gemini-3.5-flash-lite` reached its daily cap after ~469 calls earlier in the same UTC day.
- **Mock mode**: `mock-llm-v1` verifies pipelines offline; never cite mock metrics as real model benchmarks.
- **`node:sqlite` warning**: Node.js v22 prints an `ExperimentalWarning` on stderr.

## License

[MIT](LICENSE) © 2026 Anmol Srivastav
