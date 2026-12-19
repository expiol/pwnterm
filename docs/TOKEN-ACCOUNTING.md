# Token-Native Context Accounting

PwnTerm 1.1.5 replaces the old character-budget context model with token-native
accounting inspired by [Pi (`pi.dev`)](https://pi.dev/) and its
[compaction reference](https://docs.pi.dev/latest/compaction). This document
explains how context tokens are counted, which per-model differences are
accounted for, and how to configure windows such as 300k or 1M tokens.

## Pi reference

Pi's context management has four properties that PwnTerm adopted:

1. **Per-model token windows.** Models declare `contextWindow` and `maxTokens`
   (see [Models Configuration](https://docs.pi.dev/latest/models-configuration)).
   Compaction triggers at `contextTokens > contextWindow - reserveTokens`.
2. **Provider usage is ground truth.** After a model response, the context size
   is based on the provider-reported prompt + completion tokens (including cache
   reads/writes), not on a character count. Pi's
   [`calculateContextTokens`](https://github.com/earendil-works/pi-mono/blob/main/packages/coding-agent/src/core/compaction/compaction.ts)
   and `estimateContextTokens` only estimate messages appended *after* the last
   reported usage.
3. **Pi defaults.** `reserveTokens = 16384`, `keepRecentTokens = 20000`,
   `enabled = true`. The reserve only decides when compaction starts; the
   recent budget decides how much verbatim history survives.
4. **Overflow recovery.** A provider context-overflow error can trigger one
   compact-and-retry attempt instead of surfacing a hard failure.

PwnTerm keeps deterministic (no extra LLM call) summary compaction, but uses
the same trigger formula, recent-tail cut rules (never orphan a `tool_use` from
its `tool_result`), provider-usage anchor and overflow recovery.

## How PwnTerm counts context tokens

Source: [`internal/query/compaction.go`](../internal/query/compaction.go),
[`internal/query/tokens.go`](../internal/query/tokens.go),
[`internal/tokenest`](../internal/tokenest/profile.go) and
[`internal/provider/context_window.go`](../internal/provider/context_window.go).

### 1. Provider usage anchor (exact)

Each API response's usage is normalized into `query.Usage`:

- `PromptTokens` = total prompt/input tokens, including cache hits/writes.
  OpenAI-compatible providers map `prompt_tokens`; Anthropic sums
  `input_tokens + cache_creation_input_tokens + cache_read_input_tokens`.
- `ContextTokens()` = `PromptTokens + OutputTokens`.

After an assistant response, PwnTerm stores that response's real usage plus the
assistant message index and the estimated system+tools prefix of that request.
The live context size is then:

```text
contextTokens =
    lastProviderUsage.contextTokens
  + estimate(messages after that assistant message)
  + (current system/tools prefix estimate - prefix estimate at that request)
```

Before the first provider usage exists, PwnTerm estimates the whole request
(system + tool schemas + messages). After compaction the anchor is reset and
the next request starts from a fresh estimate, then re-anchors on real usage.

Tool schemas, system prompts and request overhead are included in both the
estimate and the trigger; the old character budget omitted tool schemas.

### 2. Model-family tokenizer profiles (heuristic)

Providers do not expose a local tokenizer, so the first request and trailing
messages use a family-aware estimator rather than one global chars/N value.
Weights are tokens per character:

| Profile | ASCII | CJK | Other | Notes |
| --- | ---: | ---: | ---: | --- |
| `deepseek` | 0.26 | 0.60 | 0.55 | DeepSeek documents ~0.6 token/CJK char; tool/JSON-heavy English runs measured near 4 chars/token |
| `openai` | 0.25 | 0.65 | 0.55 | ~4 English chars/token, ~1.5 CJK chars/token |
| `anthropic` | 0.26 | 0.65 | 0.55 | Claude tokenizer baseline |
| `gemini` | 0.25 | 0.65 | 0.55 | Gemini baseline |
| `qwen` / `glm` / `kimi` / `minimax` | 0.27 | 0.65 | 0.55 | Chinese-lab tokenizer baseline |
| `llama` | 0.28 | 0.70 | 0.55 | SentencePiece/Llama-style baseline |
| `local` | 0.28 | 0.70 | 0.55 | Local/self-hosted endpoints are deployment-specific and run conservative |
| `default` | 0.25 | 0.65 | 0.55 | Unknown model fallback |

Symbols/emoji use a larger fixed weight; an image block is estimated at 1200
tokens (Pi uses 4800 image chars / 4). Each message, content block and tool
schema has a small overhead.

`/context` and request traces show the active profile, e.g.
`tokenizer=deepseek`.

### 3. Per-model calibration from real usage

Profiles are only a starting point. After every response with real usage,
PwnTerm compares `actual prompt tokens` with its estimate for the same request
and learns a per-`provider|baseURL|model` scale factor:

- target scale = `oldScale × (actual / estimated)` (multiplicative, so previous
  calibration is not undone);
- exponential smoothing (`50%` old, `50%` target), clamped to `[0.4, 2.5]`;
- requests below 200 tokens are ignored as noise;
- fallback target switches select/calibrate the responding model separately.

The calibrated factor is applied to trailing-message, prefix and compaction
estimates. It appears in `/context` as `calibrated ×0.85` and in traces as
`token_scale`.

Real DeepSeek `deepseek-flash` verification (dev build, 2026-12-17):

| Scenario | Requests | Estimated prompt (first → last) | Actual prompt tokens | Calibration scale |
| --- | ---: | --- | --- | --- |
| Basic | 1 | 8,774 | 8,576 | first request uncalibrated |
| File loop | 4 | 8,810 → 9,034 | 8,604 → 9,116 | 1.00 → 0.98 |

On this workload the DeepSeek profile overestimates the first request by only
~2–3%; after the first response the calibrated estimates track actual provider
usage within ~2%. Provider usage remains the authoritative anchor regardless.

## Configuration

### Context window

| Source | Example | Precedence |
| --- | --- | --- |
| CLI flag | `pwnterm --context-window 1m` | highest |
| Environment | `PWNTERM_CONTEXT_WINDOW=300k` (alias `PWNTERM_CONTEXT_TOKENS`) | next |
| Config file | `"contextWindow": 300000` | next |
| Auto model metadata | `deepseek-flash` → 1,048,576; `gpt-4.1` → 1,047,576; `gpt-4o` → 128,000; Claude → 200,000; local fallback 32,768 | when no override |
| Fallback | hosted 128,000; local 32,768 | unknown model |

Accepted forms: plain integers and `300k`, `1m`, `1.5m`, `1,000,000`.
`auto` clears an override (`/context auto`, `config set --context-window auto`).

Auto metadata lives in
[`internal/provider/context_window.go`](../internal/provider/context_window.go).
Because new models ship regularly, any model can be overridden explicitly:

```bash
pwnterm config set --context-window 300k      # 300,000 tokens
pwnterm config set --context-window 1m        # 1,000,000 tokens
pwnterm config set --context-window auto      # back to model metadata
pwnterm --context-window 1m -p "..."          # per-session override
```

### Reserve and recent budget

Pi-style defaults are used when unset, then clamped for small windows
(`reserve` at most 25% of the window; `keepRecent` at most half of
`window - reserve`):

| Setting | Default | Override |
| --- | ---: | --- |
| `reserveTokens` | 16,384 | `--context-reserve-tokens`, `PWNTERM_CONTEXT_RESERVE_TOKENS`, `contextReserveTokens` |
| `keepRecentTokens` | 20,000 | `--keep-recent-tokens`, `PWNTERM_KEEP_RECENT_TOKENS`, `keepRecentTokens` |

Auto-compaction triggers when `contextTokens > contextWindow - reserveTokens`.
Manual `/compact` and overflow recovery additionally cap the post-compaction
message budget at half of current message tokens so explicit compaction makes
progress even in sessions smaller than `keepRecentTokens`.

### Slash commands and runtime tool

```text
/context                       # token usage, window, trigger, breakdown, profile, scale
/context set 300k              # set window override
/context set 1m                # 1,000,000 tokens
/context auto                  # clear override, use model metadata
/context reserve 16384         # tokens reserved for the response
/context keep 20000            # recent tokens kept verbatim
/compact                       # force compaction now
```

The `configure_runtime` tool accepts `context_window`,
`context_reserve_tokens` and `keep_recent_tokens` (the old `context_chars` field
is gone). `compact_now: true` still triggers immediate compaction.

### Legacy migration

- Config `contextChars` from v1.1.4 is migrated to tokens 1:1 **only when it
  fits the model token window**. An oversized legacy char budget (for example a
  2,200,000-char value on a 1M-token DeepSeek model) is discarded in favor of
  auto model metadata so compaction cannot be disabled by a unit mismatch.
- Deprecated `PWNTERM_CONTEXT_CHARS` is interpreted as tokens 1:1 and capped to
  the model window.
- `contextWindow` in v2 config is explicit and is not capped (use it for
  custom/proxy models); remove it or use `auto` to return to metadata.


## CLI cache-hit display (DeepSeek Harness style)

PwnTerm 1.1.6 shows prompt-cache effectiveness in the interactive footer and
status views using the DeepSeek Harness definition:

```text
cache hit rate = cacheRead / (uncachedInput + cacheRead + cacheWrite)
               = cacheRead / PromptTokens
```

- `PromptTokens` is the normalized total prompt count (OpenAI/DeepSeek's
  inclusive `prompt_tokens`; Anthropic's `input + cacheRead + cacheWrite`).
- `UncachedInputTokens = PromptTokens - cacheRead - cacheWrite`; this is the
  `↑` number shown in the footer, not the inclusive `prompt_tokens` value.
- The TUI footer updates live after every model response via a lightweight
  cumulative `usage` system event; it shows `↑7.7k ↓2 · cache 10.4%`.
- The per-turn footer shows the same DSH-style summary plus turns/wall time;
  cost is only printed for priced models (unknown models no longer print
  `$0.0000`) and is computed from uncached input + separate cache read/write
  pricing.
- `/status` and `/context` include exact totals:
  `cache: 10.4% hit · read 896 / prompt 8,576 · write 0 · uncached 7,680 · output 2 · context 8,578`.
- `/help` documents the footer convention. The formula also matches the
  `cache_read_input_tokens` / `prompt_tokens` values in `--debug` traces.

## Cost estimation currency and DeepSeek peak periods

Cost values are estimates, not provider invoices. DeepSeek publishes its price
in **CNY** with separate peak and off-peak rates (Beijing time, UTC+8; weekday
09:00–12:00 and 14:00–18:00 are peak, other times and weekends are off-peak).
`internal/constants.EstimateCostAt` replaces the former static USD numbers for
`deepseek-flash` and `deepseek-v4-pro`:

| Model | Off-peak (CNY / 1M tokens) | Peak (CNY / 1M tokens) |
|---|---|---|
| deepseek-flash | cache hit 0.02 · cache miss 1 · output 4 | cache hit 0.04 · cache miss 2 · output 8 |
| deepseek-v4-pro | cache hit 0.15 · cache miss 4.5 · output 13.5 | cache hit 0.30 · cache miss 9 · output 27 |

Cost is accumulated **per model response** using the responding model and the
time of that response, so a fallback switch or a session crossing a peak
boundary uses the correct model/rate. The CLI/JSON result now contains:

- `total_cost_cny` — native DeepSeek estimate (when the session used CNY models);
- `total_cost_usd` — backwards-compatible USD field (for DeepSeek this is the
  CNY amount converted at the constant `ApproxCNYPerUSD = 7.1`; it is an
  approximation, not a provider quote);
- `cost_currency` (`CNY`, `USD`, `MIXED`), `cost_period` (`peak`, `offpeak`,
  `mixed`, `flat`), `cost_price_source` and `cost_price_effective_at`.

The TUI footer displays `¥` for CNY-only sessions and `$` for USD sessions.
Task budgets can be set with `max_cost_cny` (native DeepSeek cap) and/or the
compatibility `max_cost_usd`; the engine checks the accumulated CNY/USD totals
before each model call and emits `cost_budget_reached` when either cap is hit.
Safe-point checkpoints store both usage and the per-response cost accumulator
(legacy bare-usage checkpoints still resume); this preserves peak/mixed-model
cost totals across `pwnterm resume`.
Chinese public holidays are not encoded in the price schedule: a weekday
holiday is conservatively treated as peak. Unknown models still produce no
fabricated cost. Static USD tables for non-DeepSeek providers remain
approximate list prices and should be reviewed separately.

## Trace and eval observability

Request traces (`--debug` or `PWNTERM_TRACE_FILE`) now include:

- request: `system_tokens`, `tool_tokens`, `message_tokens`,
  `estimated_prompt_tokens`, `token_profile`, `token_scale`,
  `context_window_tokens`, `context_limit_tokens`;
- response: `prompt_tokens`, `context_tokens` in addition to existing usage and
  cache metrics.

`scripts/eval/run_e2e.py` surfaces these values (`first_estimated_prompt_tokens`,
`estimated_prompt_tokens`, `token_scales`, `response_context_tokens`,
`token_profiles`, `context_window_tokens`).

## Limitations

- The local estimator is not a byte-exact tokenizer. It is designed to be a
  conservative scheduler input; real provider usage is always preferred and
  calibration adapts it per model during a session.
- Calibration is in-memory per engine/session (not persisted across restarts);
  the first request after a restart uses the model profile.
- Image token cost is a fixed estimate; high-detail vision billing can differ.
- Auto model windows are a built-in table and may lag new releases; set
  `contextWindow` explicitly for a new or custom model.
- Compaction summaries are deterministic (no extra model call), unlike Pi's
  LLM-generated structured summaries. Workspace state remains authoritative.
