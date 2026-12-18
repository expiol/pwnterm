# Prompt / Tool-Loading & Token Accounting Evaluation — v1.1.5

Date: 2026-12-17 (HST)
Model: DeepSeek `deepseek-flash` (real provider) + a zero-cost local mock for deterministic footprint/compaction measurement.
Artifacts: [`docs/eval/pwnterm-1.1.5-deepseek.json`](eval/pwnterm-1.1.5-deepseek.json), [`docs/eval/pwnterm-1.1.4-deepseek.json`](eval/pwnterm-1.1.4-deepseek.json), [`docs/eval/pwnterm-1.1.3-baseline-deepseek.json`](eval/pwnterm-1.1.3-baseline-deepseek.json), [`scripts/eval/run_e2e.py`](../scripts/eval/run_e2e.py).

## What changed in 1.1.5

- **Token-native context accounting (Pi-style)**: every model response's real prompt + completion usage is the context anchor; trailing messages, the first request and compaction cut sizing use model-aware token estimates. Auto-compaction triggers at `contextTokens > contextWindow - reserveTokens` (`reserveTokens = 16384`, `keepRecentTokens = 20000`); a provider context-overflow error triggers one compact-and-retry recovery.
- **Per-model windows and profiles**: model metadata supplies context windows (for example DeepSeek V4 `deepseek-flash` = 1,048,576; GPT-4.1 = 1,047,576; GPT-4o = 128,000; Claude = 200,000; local fallback 32,768). Operators can set `300k` / `1m` token windows with `--context-window`, `/context set`, `contextWindow`, or environment variables. Tokenizer-family profiles (DeepSeek, OpenAI, Anthropic, Gemini, Qwen/GLM/Kimi, Llama, local, default) are calibrated online from provider usage; no external tokenizer runtime is bundled.
- **Trace/eval observability**: request traces now include `system_tokens`, `tool_tokens`, `message_tokens`, `estimated_prompt_tokens`, `token_profile`, `token_scale`, `context_window_tokens` and `context_limit_tokens`; responses include `prompt_tokens` and `context_tokens`.
- **Legacy migration**: v1 `contextChars` migrates 1:1 to tokens only when it fits the model window; oversized char budgets fall back to auto model metadata. Deprecated `PWNTERM_CONTEXT_CHARS` is capped to the model window. A real operator config with `contextChars: 2200000` resolves to DeepSeek's 1,048,576-token window (auto-compact at 1,032,192), not a 2.2M-token budget.
- **Non-forced `/remote` update detection**: `GET /api/v1/update` + a dismissible top-bar chip in the React workspace and embedded fallback UI; clicking opens the release, and nothing is downloaded/installed/forced.
- **Tests**: model-profile, calibration, prefix-delta, reserve/keep clamping, legacy migration, auto-compaction, manual `/compact`, REPL `/context set 300k`/`1m`/`auto`, overflow compact-and-retry and `/remote` update endpoint (success, cache, disabled, error).

## 1. v1.1.5 token accounting (real provider)

Each scenario ran with the release-candidate `v1.1.5` binary and a temporary `PWNTERM_HOME` copied from the operator config (legacy `contextChars: 2200000`). All runs resolved the auto DeepSeek window: `1,048,576` tokens, auto-compact limit `1,032,192`, reserve `16,384`, keep-recent `20,000`.

| Scenario | Requests | Estimated prompt (first → last) | Actual prompt tokens (first → last) | Calibration scale (first → last) | Context tokens (last reply) | Pass |
| --- | ---: | --- | --- | --- | ---: | :---: |
| Basic | 1 | 8,784 | 8,584 | 1.000 | 8,648 | ✅ |
| File loop | 4 | 8,820 → 9,273 | 8,616 → 9,356 | 1.000 → 0.986 | 9,404 | ✅ |
| Progressive engagement | 4 | 8,874 → 11,164 | 8,651 → 11,225 | 1.000 → 0.980 | 11,461 | ✅ |
| Local BOLA workflow | 8 | 8,897 → 13,808 | 8,695 → 14,000 | 1.000 → 1.021 | 14,456 | ✅ |

Observations:

- **First-request accuracy**: the uncalibrated DeepSeek profile overestimated by only +2.3% to +2.6% on these workloads (it includes system + tool schemas, which dominate the prompt).
- **Calibration**: after the first response, the learned scale settled between 0.975 and 1.021; last-request estimates were −0.5% to −1.4% against provider usage. Provider-reported tokens remain the anchor; calibration only improves trailing/prefix estimates.
- **Context reality**: all scenarios ran far below the 1M window (last context 8.6k–14.5k tokens). The 1M auto window and `reserve`/`keepRecent` settings were still exercised through the smaller-window deterministic tests below.
- **Trajectory variance**: absolute input/output totals differ from the v1.1.4 baseline table below (for example BOLA used 92,766 input tokens / 3,430 output tokens across 8 requests vs 78,658 / 2,797 / 6 requests in v1.1.4); prompts and resident tools are unchanged, so this reflects stochastic model trajectories, not a regression in prompt footprint.

## 2. v1.1.5 deterministic footprint and compaction checks

- **Footprint** (`run_e2e.py --scenarios footprint`): 14 resident tools, tool schema 25,462 B, system prompt 7,849 chars. That is +204 B schema / +14 chars versus v1.1.4 (25,258 B / 7,835 chars), from the new token-context fields/descriptions in `configure_runtime`; still ~36% below v1.1.3's tool schema (40,010 B).
- **Auto-compaction under small windows** (`TestEvalContextCompactionKeepsLongEngagementWithinBudget`, window 12,000 / reserve 1,000 / keep-recent 1,500): token accounting triggered compaction during a long mocked engagement, reduced context tokens, and the next real provider-usage request was smaller than the pre-compaction context; model profile `local` + calibration handled the mock provider's usage.
- **Overflow recovery** (`TestQueryEngineOverflowRecoveryCompactsAndRetriesOnce`): a provider `context_length_exceeded` error produced a `compacted` event with `reason=overflow` and exactly one retry.
- **Manual compaction** (`TestEvalInteractiveREPLCompactWithRealMessages`): `/compact` reduced token counts and `contextTokens` tracked the post-compaction request.
- **Repeated compaction** (`TestCLIEndToEndLongTaskCompactionAndMaxTurns`): a 40-turn long task with repeated auto-compaction passed under a 16k-token window with 2k reserve / 2k keep-recent.
- **Config/slash/tokenizer** tests cover `300k`, `1m`, `auto`, reserve/keep clamping, DeepSeek-vs-OpenAI profile differences, multiplicative calibration, and legacy `contextChars` capping.
- `make eval` (deterministic mock suite) passed.

## v1.1.4 baseline: prompt/tool-loading experiment

### What changed in 1.1.4

- **Progressive tool loading (`ToolSearch`)**: the resident set is now a 13-tool core plus the `ToolSearch` meta-tool. Specialized workspace, persistent-session, plan, task and MCP tools are deferred and activated on demand. The loaded schemas remain available for subsequent turns.
- **Compact prompt and tool descriptions**: the base system prompt was compressed and the verbose built-in tool descriptions were reduced by ~55% without removing operational/security constraints.
- **Stable prompt prefix**: tool schemas are deterministically sorted instead of iterating a Go map, so identical tool sets produce identical request prefixes across processes.
- **Prompt-cache observability**: OpenAI-compatible usage parsing now captures DeepSeek `prompt_cache_hit_tokens` / OpenAI `cached_tokens`; streaming requests opt into `stream_options.include_usage` for known providers; `duration_api_ms` now measures actual API time; result usage JSON uses snake_case keys.
- **Opt-in trace**: `--debug` or `PWNTERM_TRACE_FILE` writes privacy-preserving JSONL request/response metrics (tool count/names/schema bytes, system/message sizes, SHA-256 prefixes, latency, token/cache usage). No prompts, tool output or credentials are recorded.
- **Eval suite**: deterministic mock tests assert initial footprint budgets, progressive activation, tool ordering and trace output; `make eval` runs them without an API key.

### 1. Deterministic footprint (zero-cost local mock)

Measured with `run_e2e.py --scenarios footprint` (OpenAI-compatible local mock, `--prompt-style relaxed`, one trivial request; no task bound). Both binaries ran under the same conditions.

| Metric | v1.1.3 | v1.1.4 | Change |
| --- | ---: | ---: | ---: |
| Request body | 50,735 B | 33,507 B | **−34.0%** |
| System prompt | 10,229 chars | 7,835 chars | **−23.4%** |
| Resident tools | 18 | 14 (13 core + `ToolSearch`) | **−22.2%** |
| Tool schema | 40,010 B | 25,258 B | **−36.9%** |

v1.1.4's resident set: `Agent`, `AskUserQuestion`, `Bash`, `Edit`, `Glob`, `Grep`, `Read`, `Skill`, `TodoWrite`, `ToolSearch`, `WebFetch`, `Write`, `configure_engagement`, `configure_runtime`. Task-bound sessions still make the full workbench discoverable, but only the used schemas become resident. Loading a tool changes the tool prefix once (a cache-invalidation tradeoff); after that the prefix is stable again.

### 2. Real-provider E2E (same prompts/fixtures, v1.1.3 vs v1.1.4)

Run with the release binary (`v1.1.4`) and the preserved `v1.1.3` binary. Each scenario gets a fresh temporary `PWNTERM_HOME`; the operator config is copied to it for the run and deleted afterward. `--yes` is used for non-interactive print mode. All scenarios passed.

| Scenario | Version | Input tokens | Output tokens | Cache-read tokens | Turns | Tool results | Wall | Pass |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| Basic (no tools) | v1.1.3 | 12,329 | 59 | n/a* | 0 | 0 | 687 ms | ✅ |
| Basic (no tools) | v1.1.4 | 8,438 | 18 | 896 | 0 | 0 | 454 ms | ✅ |
| File write/read loop | v1.1.3 | 63,556 | 591 | n/a* | 4 | 4 | 3,696 ms | ✅ |
| File write/read loop | v1.1.4 | 26,008 | 276 | 17,920 | 2 | 2 | 2,613 ms | ✅ |
| Progressive engagement | v1.1.3 | 78,323 | 2,103 | n/a* | 4 | 6 | 9,007 ms | ✅ |
| Progressive engagement | v1.1.4 | 41,107 | 1,004 | 8,576 | 3 | 5 | 6,502 ms | ✅ |
| Local BOLA workflow | v1.1.3 | 295,443 | 6,321 | n/a* | 14 | 19 | 28,387 ms | ✅ |
| Local BOLA workflow | v1.1.4 | 78,658 | 2,797 | 29,056 | 6 | 8 | 12,161 ms | ✅ |

\* v1.1.3 did not parse or report provider cache-hit token fields; its `0` cache-read value is a reporting limitation, not evidence that no provider-side caching occurred. v1.1.4 reports `cache_read_input_tokens` as a subset of the provider's total prompt tokens (DeepSeek `prompt_cache_hit_tokens`). For v1.1.4, total prompt tokens are represented by the `input_tokens` column.

Scenario checks (v1.1.4, all true):

- **Basic**: `success` result and `OK` in assistant output.
- **File**: `eval_note.txt` exists and contains exactly `ALPHA-42`.
- **Progressive engagement**: task, asset and high-severity finding created; `ToolSearch` used twice before `insert_assets`/`report_finding`; no network traffic.
- **Local BOLA**: task, two identities, recorded traffic and a finding created; model used `ToolSearch` before `upsert_identity` and `traffic_replay_matrix`.

### Observations

- **Deterministic footprint**: the per-request base cost is smaller even before any tool loading; the tool-schema reduction is the largest single saving.
- **The model discovers deferred tools**: DeepSeek successfully called `ToolSearch` and then used the loaded tools in both progressive-engagement and BOLA runs. Two searches were needed in the progressive case because the agent loaded capabilities in stages.
- **Cache reuse within a loop**: in a file-loop trace (same resident tool set across turns), the request prefix hash stayed constant (`7246bd0549c0f75e`) and DeepSeek cache hits grew from 768 → 8,448 → 8,576 tokens across turns. The new usage fields make this measurable.
- **BOLA variance**: model trajectories are stochastic. A second exploratory BOLA run produced 65.6k input tokens / 5 turns for v1.1.4 and 151.1k / 8 turns for v1.1.3 under the same prompt/fixture; the scripted table above is a separate run. All runs in both versions completed the BOLA workflow. The robust result is the deterministic footprint plus the consistent direction of the real-provider token reduction.

## 3. Reproduce

```bash
# Deterministic eval suite (mock model; no API key needed)
make eval

# Zero-cost footprint only
python3 scripts/eval/run_e2e.py --binary ./pwnterm --scenarios footprint

# Real-provider eval (consumes API tokens; reads config via a temp home, never prints keys)
python3 scripts/eval/run_e2e.py --binary ./pwnterm --scenarios all \
  --config ~/.pwnterm/config.json --label v1.1.5 \
  --out /tmp/pwnterm-eval-1.1.5.json
```

`run_e2e.py` creates loopback-only fixtures, runs the selected binary with `-p --json --yes`, parses the JSON result/usage fields plus the trace file, checks scenario artifacts, and prints a JSON summary. API keys are only copied into the temporary PWNTERM home (mode 0600) and removed with it. The local fixtures are intentionally vulnerable test services; use authorized targets only.

## 4. Limitations

- Single-run comparison for each real scenario; provider output and tool trajectories vary between runs. Absolute token counts are not guarantees.
- One model family (`deepseek-flash`) was exercised against a real provider in this report. Tokenizer profiles and calibration for other families are covered by deterministic tests, not live-provider runs here.
- The local estimator is heuristic (not a bundled byte-exact tokenizer); provider usage is authoritative whenever available. Calibration adapts per model during a session but is not persisted across restarts.
- The footprint mock reports fixed usage (100 prompt / 5 completion tokens), so its token metrics do not validate tokenizer accuracy; real-provider scenarios do.
- The footprint measurement uses a trivial one-request mock session (best for isolating system/tool overhead); real task conversations add message history and tool output costs.
- Loading deferred tools changes the tool prefix and can invalidate provider prompt caches once per load. The design favors lower resident schema cost and explicit capability discovery; models that load many tools lose part of the savings.
- Baseline cache-hit tokens and API latency were not instrumented in v1.1.3; those comparisons are limited to the new metrics.
