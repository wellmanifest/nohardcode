# Wellmanifest No-Hardcode Standard Specification
## `wellmanifest/nohardcode@v1`

## 1. Scope & Status

This specification defines normative rules for identifying, preventing, and eliminating hardcoded values, brittle static heuristics, rigid algorithms, and static assumptions across all repositories complying with the `wellmanifest` standard.

Status: `0.2.0-dev`.

---

## 2. Normative Rules

### `NOHARDCODE-001`: Natural Language & Intent Decoupling
1. Codebases MUST NOT maintain static arrays (`list`, `tuple`, `set`), pipe-delimited phrase helper strings (`_phrases("a|b|...")`, `"a|b|...".split("|")`), or regex keyword alternation groups (`>= 6` natural language word branches) of more than 5 natural language keyword literals for intent classification where semantic classification is required.
2. User intent mapping MUST use a semantic router, embedding model, or local LLM prompt (`wellmanifest/nl-dsl-llm`, `wellmanifest/nl-uri-dsl-llm`) with tolerance for grammatical inflection, typos, and phrasing variations.
3. Keyword lists in legacy bridges MUST provide a deterministic fallback or escalation to an LLM evaluator before raising an unknown-command error.

### `NOHARDCODE-002`: UI Spatial Coordinate Decoupling
1. Automation scripts MUST NOT emit fixed, hardcoded absolute mouse click coordinates `(x, y)` (positional or keyword `x=..., y=...`) without explicit dynamic bounding box calculation.
2. Element positioning MUST be derived dynamically using visual object detection (YOLO / `twinerd-vision`), accessibility trees, or OCR text bounding boxes.

### `NOHARDCODE-003`: Visual Label & Text Dynamic Extraction
1. Canvas, VNC, and KVM screen interactions MUST use OCR (Tesseract OCR / EasyOCR) to dynamically localize target text elements when DOM selectors are unavailable, and MUST NOT rely on brittle multi-index positional XPath or `nth-child` CSS chains.
2. OCR confidence thresholds MUST be configurable per environment (defaulting to `>= 60.0`).

### `NOHARDCODE-004`: Declarative Business Logic (JEV / Policy DSL)
1. Multi-branch decision logic containing more than 4 consecutive conditional branches based on data values, or branching directly on hardcoded ticket/issue IDs (`PLF-*`, `TICKET-*`, `ISS-*`, `GH-*`), SHOULD be externalized into declarative JSON/YAML expressions (JEV / JSONLogic / `wellmanifest/policy-dsl`).
2. Hardcoded thresholds and coefficients MUST be loadable from external policy manifests.

### `NOHARDCODE-005`: Plaintext Credential Prohibition
1. Source files, documentation, and configuration templates MUST NOT contain plaintext API keys, tokens, passwords, or cryptographic private keys.
2. All persistent secrets MUST comply with `wellmanifest/secrets` (AES-256-GCM authenticated envelopes, `0600` permissions, origin-bound access).

### `NOHARDCODE-006`: Environment & Port Externalization
1. Hostnames, IP addresses, and TCP/UDP ports MUST NOT be hardcoded as string/int literals in application logic.
2. Configuration MUST resolve through standard environment variables conforming to `wellmanifest/env-dsl` (`SNAKE_CASE=value`).

### `NOHARDCODE-007`: Structured Logging & Codified Errors
1. Applications MUST NOT emit unstructured raw string prints (`print()`, `console.log()`) for operational events or fatal conditions.
2. All errors and exceptions MUST adopt structured error codes documented in `errors/{CODE}.md` runbooks according to `wellmanifest/logs`.
3. The reference checker exempts tooling whose interface is console output: a repository-relative directory component `bin`, `scripts`, `cli`, `test(s)` or `benchmark(s)`; a filename word (split on `_`, `-`, `.`) `check`, `cli`, `conformance`, `test(s)`, `conftest` or `benchmark`; or `__main__.py`. Substrings never match (`latest.py`, `checkout.py` and `client.py` are production code).

### `NOHARDCODE-008`: PII & Test Fixture Hygiene
1. Test fixtures, sample datasets, and mock objects MUST NOT contain real personal data (PII) of real individuals or production systems.
2. Data masking, synthetic generation, or pseudonymization conforming to `wellmanifest/anonym` MUST be applied.

### `NOHARDCODE-009`: Filesystem Path Portability
1. Code MUST NOT assume user home directory names (e.g. `/home/tom`, `C:\Users\tom`).
2. Paths MUST be resolved dynamically via standard platform APIs (`Path.home()`, `XDG_*`, or `tempfile`) and bounded runtime leases (`wellmanifest/account-runtime`).

### `NOHARDCODE-010`: Code Duplication & Shared Module Reuse
1. Codebases MUST NOT copy-paste identical function bodies (`>= 4` AST statements) or duplicate environment-variable endpoint defaults (`os.getenv` / `os.environ.get`) across multiple modules.
2. Duplication detected by AST analysis (`semcod/redup`, `nohardcode_check.py`) MUST be extracted into a single canonical helper or `config_binding` source conforming to `wellmanifest/ssot`, `wellmanifest/reuse`, and `wellmanifest/modularity`.

### `NOHARDCODE-011`: Adaptive Thresholds, Timeouts & Rate Governors
1. Applications MUST NOT rely on arbitrary, hardcoded static sleeps (`sleep(5)`), fixed timeouts, or static retry limits in production workflows.
2. Network calls, IPC requests, and LLM queries MUST employ dynamic latency tracking (Exponentially Weighted Moving Average — EWMA RTT estimation), exponential backoff with full jitter, and circuit breaker governors (`wellmanifest/performance`).
3. Concurrency limits and batch sizes MUST scale adaptively based on available memory, queue depth, and provider token-rate feedback.

### `NOHARDCODE-012`: Resilient Schema Extraction & Document/DOM Decoding
1. Ingestion and automation pipelines MUST NOT hardcode rigid, brittle single-path object navigation (such as chained constant string dictionary subscripts of depth `>= 4`) or fragile regex parsers that break on upstream schema evolution or UI redesigns.
2. Extraction MUST use tolerant recursive tree visitors with candidate node filtering, schema-guided healing, or zero-shot structured LLM/vision fallback extractors (`wellmanifest/nl-dsl-llm`).
3. When parsing structured web/API payloads, parsers MUST maintain multi-tier fallback ladders (primary component $\to$ secondary component $\to$ semantic extraction) rather than failing closed on non-critical format deviations.

### `NOHARDCODE-013`: Dynamic Model, Provider & Engine Capabilities Routing
1. AI agent systems MUST NOT hardcode specific proprietary or open-weights model strings (e.g. `"gpt-4o"`, `"claude-3-5-sonnet"`, `"qwen3.5:0.8b"`, `"llama3:8b"`, `"deepseek-r1"`) or provider endpoints directly into operational task handlers.
2. Model invocation MUST be dispatched through a Capability-Based Model Router (`wellmanifest/llm`, `wellmanifest/nl-dsl-llm`, `wellmanifest/nl-uri-dsl-llm`) specifying abstract requirements (e.g. `speed: low-latency`, `reasoning: deep`, `context_budget: 128k`, `offline_capable: true`).
3. Systems MUST implement dynamic fallback cascades: Local Embedded/ONNX/Ollama $\to$ Cloud API $\to$ degraded deterministic heuristic fallback.

### `NOHARDCODE-014`: Declarative Goal-Driven DAG Planning & Reactive Workflows
1. Multi-step operations MUST NOT be hardcoded into rigid procedural functions, imperative retry loops with fixed `sleep()` delays, or static step-by-step sequences.
2. Complex workflows MUST be structured as declarative Directed Acyclic Graphs (DAG) or Goal-Driven Plans evaluated by an execution engine (`wellmanifest/poa`).
3. Workflow engines MUST support autonomous self-healing reflection loops (Plan-Act-Observe-Diagnose-Repair) and reactive CQRS event chains (`wellmanifest/repair-lifecycle`) to recover from unexpected environmental drift.

### `NOHARDCODE-015`: Environment & Hardware Capability Discovery
1. Systems MUST NOT hardcode display server targets (`DISPLAY=":0"`), viewport resolutions (`1920x1080`), CPU core counts (`threads=8`), or hardware accelerator strings (`"cuda:0"`).
2. Runtimes MUST discover display sockets dynamically (X11 / Wayland / Xvnc), probe hardware capabilities via standard APIs (`os.sched_getaffinity()`, `torch.cuda.is_available()`, Vulkan/OpenCL probes), and dynamically scale canvas/viewport dimensions.

### `NOHARDCODE-016`: Fuzzy Phonetic Matching & Lexical Resilience
1. Natural language and voice processing systems MUST NOT rely solely on hardcoded static dictionaries of phonetic typo variants (`>= 6` surface keys mapping to `<= 2` target values), dialect slang, or regex suffix-stripping stemmers (`re.sub(r"(?:...)$", "", word)`).
2. Systems MUST combine fuzzy string metrics (Levenshtein edit distance, Jaro-Winkler) and phonetic algorithms (Double Metaphone, Soundex) with vector embedding nearest-neighbor search and LLM context disambiguation (`wellmanifest/nl-uri-dsl-llm`).

### `NOHARDCODE-017`: Feedback-Driven Prioritization & Dynamic Scoring
1. Decision, recommendation, and scheduling engines MUST NOT hardcode fixed linear scoring equations (`w1 * x + w2 * y` with static float coefficients) or arbitrary static prioritization weights.
2. Priority scores and recommendation rankings MUST adjust adaptively using online feedback loops, Multi-Armed Bandit policies (Thompson Sampling / Upper Confidence Bound), and outcome tracking (`wellmanifest/saas-lifecycle`, `wellmanifest/agent`).

### `NOHARDCODE-018`: Declarative Rules DSL for Fleet & Repository Policy Registries
1. Fleet governance and validator systems MUST NOT maintain hand-edited monolithic static JSON registries enumerating `>= 10` `owner/repo` entries (`repositories`, `projects`, or `targets`) without declaring `"source_dsl"` / `"generated_by"` provenance or providing accompanying `*.rules.dsl` rules.
2. Multi-repository policies MUST be compiled from a declarative Rules DSL (`wellmanifest/merge`, `wellmanifest/policy-dsl`) backed by CI workflow/profile inspection, cross-field check reconciliation, an advisory SHA-256 fingerprint cache under `.subactor/cache/`, and incremental `refresh-repo` verification hooks triggered on project CI generation.

---

### 2.0 Scanned files and coverage

Line rules (NOHARDCODE-005, 006, 009, 011) run on `.py .ts .tsx .js .jsx
.json .sh .yaml .yml .c .h .cc .cpp .hpp .oql .toml .conf .ini .service
.container`, `.env*` and `Dockerfile*`; AST rules stay Python-only. In C-like
files only `//`, `/*` and `*` lines are comments, so `#define` is checked.
NOHARDCODE-006 covers loopback endpoints with a port and private (RFC 1918)
host addresses with or without a port; network ranges such as
`192.168.1.0/24` and `.0`/`.255` addresses are not endpoints.
The default of an environment lookup is the env-dsl remedy, not a finding:
`os.getenv("X", "...")` / `os.environ.get(...)` in Python, the `||`/`??`
fallback directly after an UPPER_SNAKE configuration key in JS/TS
(`process.env.BASE_URL || "..."`, `config().API_URL ?? "..."`), and
`${NAME:-...}` in shell. In `.env*` files a `KEY=value` line is that
configuration, so a loopback endpoint there is not a finding; a private (RFC 1918)
host address still is, because a tracked env file must not pin rig or LAN
topology. NOHARDCODE-011 exempts tests, fixtures, mocks and
benchmarks by repository-relative path component or filename word, never by
substring.

The JSON report includes `summary.coverage` (`scanned`, `excluded_by_policy`,
`unsupported`), so a clean result is always read together with what it
covered.

### 2.1 Reviewed inline waivers

A reviewed exception is written on the flagged line:

```python
DEFAULT_HOST = "127.0.0.1:11434"  # nohardcode: allow NOHARDCODE-006 -- fallback for OLLAMA_HOST
```

The rule id MUST match the finding and the reason after `--` is mandatory.
A waived finding stays in the report (`waived: true`, `waiver_reason`) and is
counted in `summary.waived`, but it never counts as a blocking error. A
pragma without a reason, or naming another rule, has no effect. Waivers are
for reviewed, local exceptions; disabling a rule repository-wide belongs in
the policy `rules` map.

Formats without trailing comments (Dockerfile, where `#` after an instruction
is an argument) put the same pragma on a comment-only line directly above the
finding:

```dockerfile
# nohardcode: allow NOHARDCODE-006 -- container probes its own port
HEALTHCHECK CMD curl -f http://127.0.0.1:8080/health
```

### 2.2 Policy waivers

JSON has no comments. Such exceptions are listed in the policy:

```json
"waivers": [
  {"path": "main/controller_config.json", "rule": "NOHARDCODE-006",
   "match": "192.168.4.1", "reason": "SoftAP's own address on the device"}
]
```

`path` is an exact repository-relative path (no globs, no `..`), `rule` must
match the finding, `reason` is mandatory and `match`, when given, must occur in
the finding message. Covered findings are reported as waived exactly like
inline waivers. An invalid waiver fails policy validation
(`NOHARDCODE_WAIVER_INVALID`). The active policy file itself is not scanned,
because its `match` strings are the reviewed values.

## 3. Conformance Profiles

- **Strict**: All rules (`NOHARDCODE-001` through `NOHARDCODE-018`) are evaluated as blocking errors (`exit code 1`).
- **Balanced (Default)**:
  - Blocking errors: `NOHARDCODE-005` (Secrets), `NOHARDCODE-006` (Endpoints), `NOHARDCODE-007` (Logging), `NOHARDCODE-009` (Paths), `NOHARDCODE-013` (Model Bindings), `NOHARDCODE-015` (Hardware Assumptions).
  - Warnings with remediation guidance: `NOHARDCODE-001` through `NOHARDCODE-004`, `NOHARDCODE-008`, `NOHARDCODE-010`, `NOHARDCODE-011`, `NOHARDCODE-012`, `NOHARDCODE-014`, `NOHARDCODE-016`, `NOHARDCODE-017`, `NOHARDCODE-018`.
- **Permissive**: All findings are advisory warnings with automated planfile ticket suggestions.
