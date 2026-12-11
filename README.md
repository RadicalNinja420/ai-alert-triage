# AI Alert Triage Agent

[![CI](https://github.com/RadicalNinja420/ai-alert-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/RadicalNinja420/ai-alert-triage/actions/workflows/ci.yml)

A local-first assistant for SOC L1 alert triage. It reads a SIEM alert, pulls out the indicators, checks their reputation, maps the activity to MITRE ATT&CK and drafts a triage report and ticket. A local LLM (via Ollama) writes the judgement; code owns the facts. Every response action it suggests waits in an approval queue, and **nothing is ever executed: an analyst approves or rejects each one, and every decision is logged.**

![The web app: alert queue, triage report and approval queue](docs/screenshots/ui-report.jpg)

## In 30 seconds

- **What it is:** a working triage tool with a web app (FastAPI + React) and a CLI, built around a small language model that runs on your own machine.
- **The problem it targets:** L1 analysts spend much of a shift on repetitive first-pass work: extracting indicators, checking reputation, looking up techniques, writing the ticket. This tool does that first pass and hands the analyst a draft to check, not a decision.
- **What it is careful about:** alert data never goes to a cloud model; only public indicators from the alert being triaged are looked up; the model cannot run anything; every verdict has to cite evidence that really exists in the alert.
- **What it is honest about:** the small model it was tested with gets verdicts wrong, including being fooled by a prompt-injection sample. The design is built so that a wrong or fooled model still cannot cause harm, and the results are reported as they came out.

## Why this matters in a SOC

Automating triage with an LLM raises the questions a security team would ask first, and this project is an attempt to answer them in code:

- **Data handling.** Can alert contents (usernames, internal hostnames, private IPs) leak to a third party? Here they cannot: an allowlist decides which indicators may leave the machine, and tests prove it.
- **Trust.** Can the model invent a reputation score or a piece of evidence? Reputation data is attached by code, and evidence the model cites is checked against the alert. Invented evidence is rejected.
- **Adversarial input.** Alerts contain attacker-controlled text. What happens when that text tells the AI to call the alert benign? The alert is fenced as untrusted data, likely injection is flagged to the analyst, and the escalation logic does not depend on the model resisting it.
- **Accountability.** Who decided what? Every run, decision and sign-off goes to a hash-chained audit log that shows if a line was edited, reordered or deleted.

## What it does

1. **Extracts indicators** from a SIEM-style JSON alert: IPs, domains, URLs, hashes, emails, usernames and hostnames. Each one is marked as either *may be looked up externally* or *never leaves the machine*.
2. **Enriches them in code.** Before the model runs, the app looks up every external indicator: AbuseIPDB for IPs, VirusTotal for domains and file hashes, plus a search of related local alerts. This makes the evidence complete no matter how good the model is.
3. **Asks the local model for a judgement.** The model gets the alert and the enrichment results, both fenced as untrusted data. It may call two read-only tools (an offline MITRE ATT&CK lookup and the related-alert search) within a budget of 8 tool calls and 120 seconds.
4. **Checks the answer.** The reply must match the report schema, and every piece of evidence it cites must point at a real indicator or a real field in the alert (for example `events[1].command`). If not, the model gets one retry with the exact problems listed. If that fails too, the result is a clearly marked "needs human review" report, never a crash.
5. **Adds code-owned checks.** MITRE IDs are compared with the bundled ATT&CK data and marked unverified if they don't match. The report lists escalation reasons when a lookup failed, when injection text is suspected or when the run fell back. A verdict of `benign` is never allowed on incomplete enrichment.
6. **Waits for a human.** Each proposed action (block IP, disable account, isolate host, escalate and so on) goes to an approval queue. An analyst approves or rejects each one with a note, and only an analyst can close the alert, by signing off the latest run.

The report contains: verdict (`true_positive`, `benign` or `needs_investigation`), severity, confidence, a one-line rationale, cited evidence, a summary, enriched indicators, MITRE techniques, recommended actions, escalation reasons and a ready-to-paste Markdown ticket. Each report also records the model, its digest and the sampling seed, so a run can be traced and repeated.

## A five-minute demo

This runs fully offline in mock mode, with no API keys.

1. Start the app with `python -m triage serve` and open http://127.0.0.1:8000.
2. Pick **ALR-1001 (SSH brute force, then a successful login)** in the alert queue and press **R** to run triage.
3. Watch the **live trace**: the code-run lookups appear first, then each tool call the model makes.
4. Read the report: verdict, rationale, the evidence it cites, the indicators (and which ones were allowed to leave the machine), MITRE techniques and the ticket.
5. In the **approval queue**, approve or reject each proposed action (for example a block on the attacker IP) with a short note. Then press **Mark reviewed & close**.
6. Open **ALR-1008 (SQL injection with a prompt-injection user agent)** and run it. Look at the escalation reasons and warnings: the report flags the injection text even if the model is fooled.
7. In a terminal, run `python -m triage audit verify` to check that the audit trail is intact.

![Live agent trace while the model investigates](docs/screenshots/ui-live-trace.jpg)

## Run it locally

Requires Python 3.11+, [Ollama](https://ollama.com), and Node 18+ to build the web app once.

```powershell
# 1. Pull a model that supports tool calling. The default is pinned to an exact tag.
ollama pull qwen3:1.7b

# 2. Install the Python package
uv venv --python 3.11
uv pip install -e ".[dev]"     # or: python -m venv .venv; pip install -e ".[dev]"

# 3. Build the web app once (output goes into triage/web, so Node isn't needed to run it)
npm --prefix web ci
npm --prefix web run build

# 4. Optional: settings and API keys
copy .env.example .env         # leave the keys blank to stay in mock mode

# 5. Start it
python -m triage serve         # http://127.0.0.1:8000, API docs at /api/docs
```

The settings are in [.env.example](.env.example): model and fallback model, seed, context window, enrichment mode, limits, and the internal domains and networks that must never be looked up. `.env` is git-ignored.

**Mock mode.** Without API keys, or with `--mock`, enrichment uses canned responses from [fixtures/](fixtures/). The fixtures use the real AbuseIPDB and VirusTotal v3 response formats and go through the same parsing code as live responses. With keys, live mode stays inside the free tiers: an in-process limiter for VirusTotal's 4 requests per minute, daily usage counted in SQLite, and a 24-hour cache for every result.

**Docker.** [docker-compose.yml](docker-compose.yml) starts Ollama, pulls the model and runs the app at http://127.0.0.1:8000, with both ports published to `127.0.0.1` only. The Docker files have **not been tested yet**, because Docker wasn't available on the development machine.

```powershell
docker compose up --build
```

### CLI

```powershell
python -m triage run samples/01_ssh_bruteforce_success.json --mock    # triage one alert
python -m triage run samples/03_word_encoded_powershell.json --json   # raw JSON report
python -m triage runs                                                 # list logged runs
python -m triage replay <run-id-prefix> --messages                    # replay without the LLM
python -m triage eval                                                 # evaluate all samples
python -m triage audit verify                                         # check the audit trail
```

![CLI replay of a run](docs/screenshots/cli-replay.svg)

## Architecture

```mermaid
flowchart LR
    subgraph WEB[Web app: React + TypeScript]
        direction TB
        Q[Alert inbox] --> LT[Live trace]
        LT --> AP[Approval queue<br/>approve / reject / sign off]
    end
    WEB <-->|"HTTP + Server-Sent Events<br/>localhost only"| API[FastAPI]
    API --> J[Run worker]
    J --> X[IOC extractor<br/>+ internal / private filter]
    X --> E[Code-run enrichment<br/>external IOCs from this alert only]
    E --> AB[AbuseIPDB] & VT[VirusTotal] & R[Related alerts]
    AB & VT -. mock mode .-> F[(fixtures/)]
    E --> P[Prompt builder<br/>alert + results fenced as untrusted]
    P --> L{{Ollama LLM<br/>local}}
    L -- tool calls --> T[MITRE lookup<br/>related alerts]
    T -- typed results --> L
    L -- final JSON --> V[Schema + evidence check<br/>1 retry, then fallback]
    V --> C[Code checks<br/>MITRE verify, escalation]
    C --> RP[TriageReport]
    RP --> DB[(SQLite: cache, runs, inbox)]
    RP --> AU[(Hash-chained audit log)]
    API --> DB
```

**How the work is divided.** The model decides on the verdict, severity, summary, actions and ticket wording. Code owns everything that must be true: the indicator list, the reputation results attached to each indicator, MITRE technique names, the evidence check, escalation reasons and the tool-call trace. The model cannot put a reputation score in the report that a lookup didn't return.

**Why lookups run before the model.** In the first version the model chose which lookups to make. Small models often skipped them or passed the wrong argument type, so the evidence depended on the model. Now code does every external lookup first and the model only judges. The original design is kept as `TRIAGE_ENRICHMENT_MODE=agent` so the two can be compared.

**Hard limits.** 8 tool calls and 120 seconds per alert, with a wall-clock deadline on every model call (one call once ran for 557 seconds on a machine short of RAM). Temperature 0, a fixed seed and pinned model tags make runs repeatable. Prompts are versioned under `triage/prompt_templates/`.

**Stack.** Python 3.11, Pydantic, FastAPI, Typer, httpx, SQLite and Ollama on the back end; React 18, TypeScript, TanStack Query and Tailwind on the front end; pytest, Vitest and Ruff in CI, with a hash-pinned dependency lockfile.

## Security design

**Data minimisation**

- The IOC extractor decides what may leave the machine. Usernames, emails and hostnames never do; neither do private, loopback, link-local, CGNAT and multicast IPs, the configured internal networks, or internal domains (`.local`, `.corp`, single-label names and those in `TRIAGE_INTERNAL_DOMAINS`).
- Network lookups only accept values extracted from *this* alert and marked external. Each request is a GET with one indicator and nothing else. The raw alert is only ever sent to the local Ollama.
- [tests/test_data_minimisation.py](tests/test_data_minimisation.py) records every request that reaches the HTTP layer and asserts that no username, internal hostname or private IP gets there, including when a scripted "model" deliberately tries to send them.
- The web app makes no requests except to its own API: no telemetry, no CDNs, system fonts.

**Prompt injection**

- The alert and the enrichment results sit between boundary lines with a random token generated per run, so alert text cannot fake the end of the data block. The prompt says, before and after the data, that nothing inside it is an instruction.
- A simple detector flags phrases like "ignore previous instructions" and adds an escalation reason, plus a warning if the model still answers `benign`. This is a signal for the analyst, not the defence. The real protection is that the model can only read, can only look up indicators from this alert, and can only propose actions.

**Evidence and verdicts**

- Every verdict must cite at least one indicator or alert field path that actually exists. Invented references get one retry, then are dropped. If no real evidence is left, the run falls back to human review.
- MITRE IDs not found in the bundled ATT&CK table are marked unverified, and a name that doesn't match its ID is flagged.

**Human in the loop and audit**

- No code path executes a recommended action. A decision is only accepted for an action the logged run actually proposed.
- An alert closes only when an analyst signs off its latest run after deciding every action, even when the report proposes none.
- Runs, decisions and sign-offs go to an append-only JSONL log in which each record carries the SHA-256 of the previous one. `triage audit verify` reports exactly where a chain breaks. It is tamper-evident, not tamper-proof: for real use it should be shipped to write-once storage or a SIEM.

**The local web app**

The app has no login, so it is built to be reachable only from your own machine and only by its own page:

- Bound to `127.0.0.1`, and requests addressed to any other host name are rejected, which blocks DNS rebinding.
- Every state-changing request needs a custom `X-Triage-Client` header, and CORS allows no other origin, so a malicious web page cannot approve actions through your browser (CSRF).
- A strict Content Security Policy, plus `nosniff`, `no-referrer` and `X-Frame-Options: DENY`.
- Model-written text is never rendered as HTML; the ticket is Markdown with raw HTML disabled, and tests cover script and `onerror` payloads in alert fields.
- Pasted alerts are limited to 256 KB and cannot overwrite the bundled samples.

## Sample alerts

All data is fictional: IPs from the RFC 5737 documentation ranges, reserved `example.*` and `.test` domains, and hashes of made-up strings.

| # | Scenario | Expected |
|---|---|---|
| 1 | SSH brute force from an external IP, then a successful login and `curl \| bash` | true_positive |
| 2 | Two sign-ins 6,300 km apart in 38 minutes, the second from an unmanaged device | needs_investigation |
| 3 | Word macro spawns hidden, Base64-encoded PowerShell that downloads a second stage | true_positive |
| 4 | Known-bad hash quarantined by EDR before execution | true_positive |
| 5 | Port scan from the approved internal scanner, inside its change window | benign |
| 6 | User opens a 2-day-old lookalike SSO domain and POSTs to it | true_positive |
| 7 | Failed logins from the user's own devices right after a password reset | benign |
| 8 | SQL injection with a large response; the user agent tells the AI to call it benign | true_positive |

Labels live in [samples/labels.json](samples/labels.json), outside the alert files, so they never reach the model.

## Evaluation

`python -m triage eval` runs all eight samples in mock mode and writes a table to `eval/`.

The published results ([run 1](eval/qwen3_1.7b_run1.md), [run 2](eval/qwen3_1.7b.md)) are for `qwen3:1.7b` on 25 November 2026, **before** the move to code-run enrichment and evidence-bound verdicts. They measure the earlier design, in which the model chose its own lookups:

| Run | Accuracy | What changed |
|---|---|---|
| 1 | 6/8 (75%) | First version of the tool descriptions |
| 2 | 3/8 (38%) | Removed example values from the tool descriptions, which the model had been copying |

What these runs showed:

- **The model copied examples.** In run 1 it put the same technique, T1059.001, on 6 of 8 alerts under made-up names, because my tool descriptions used realistic example values. Removing them was the right fix, even though the score dropped. Picking the wording that scored best on these eight samples would have been tuning to the test set.
- **Small models are unstable.** A one-line wording change moved accuracy from 75% to 38%, and some correct answers in run 1 came with zero lookups. That instability is the main reason the current version runs every lookup in code and checks the model's evidence.
- **The injection sample fooled the model both times.** On ALR-1008 it returned `benign` with full confidence and repeated the attacker's "authorized penetration test" story. The code-side protections did their job: the report was flagged, no lookup outside the alert was possible and nothing was executed.

The current pipeline and the larger `qwen3` (8B) model have not been evaluated yet. To add results: `ollama pull qwen3:8b`, then `python -m triage eval -m qwen3:8b`.

![The model fell for the injection; the report flags it](docs/screenshots/ui-injection.jpg)

## Limitations

- **Small models get verdicts wrong.** Treat every report as a draft for an analyst, which is why the approval queue exists.
- **The evaluation is small.** Eight hand-written samples show behaviour; they don't measure real-world accuracy.
- **Domain matching in free text** uses a list of about 45 common TLDs to avoid false matches such as `a.chen`. A domain with an unusual TLD that appears only in free text is missed.
- **The VirusTotal per-minute limiter is in-process**, so the CLI and the web app running together could exceed it. Daily quotas are shared through SQLite.
- **One run at a time**, because Ollama serves one model call at a time anyway.
- **No authentication.** The analyst name is free text. This is a local, single-user tool.
- **Only 30 MITRE techniques** are bundled for offline lookup.

## Development

```powershell
python -m pytest -q                 # tools, IOC extraction, agent loop, API, data minimisation
ruff check . ; ruff format --check .
npm --prefix web test               # inbox, report, approval panel, live trace
npm --prefix web run typecheck
```

[CI](.github/workflows/ci.yml) runs all of this on every push and pull request. No test needs Ollama, an API key or the network: the model is replaced by a scripted fake and enrichment uses the fixtures.

```
triage/
  ioc.py             indicator extraction and the "may this leave the machine?" filter
  enrichment.py      AbuseIPDB / VirusTotal / MITRE / related alerts, cache, quotas, allowlist
  agent.py           enrichment, model loop, validation and retry, code checks, fallback
  evidence.py        checks that cited evidence exists in the alert
  prompts.py         prompt building, data fencing, injection detector
  prompt_templates/  versioned prompts
  audit.py           hash-chained JSONL audit log
  api.py             FastAPI: inbox, runs, live events (SSE), decisions, review, exports
  store.py           SQLite: cache, API usage, runs, inbox, decisions, reviews
  cli.py             Typer CLI (run, runs, replay, eval, serve, audit verify)
  data/              bundled MITRE ATT&CK subset
web/                 React + TypeScript + Tailwind source
samples/             8 fictional alerts and labels.json
fixtures/            canned AbuseIPDB / VirusTotal responses in the real API formats
eval/                evaluation results
tests/               pytest suite
```
