# Proyecto Oráculo

**Deterministic access-control (IDOR/BOLA) and state-mutation validation engine for security pipelines with LLM agents.**

Autonomous security agents routinely misclassify `HTTP 200` Soft-403s, public resources, and volatile JSON noise (`timestamp`, `request_id`) as data leaks, while using a second LLM as a judge introduces cost, latency, and non-determinism. **Proyecto Oráculo** separates discovery from verification: it runs deterministic multi-identity HTTP checks (`owner A`, `attacker B`, `non-existent control C`, and `anonymous`) and emits a structured verdict (`probado`, `refutado`, or `no_concluyente`) alongside sanitized evidence for downstream LLM agents.

## Quickstart (12-Scenario Local Regression Suite)

Only `requests` is required (the synthetic test lab uses Python's standard library `http.server`).

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 demo/run_benchmark.py
```

### Local Regression Suite Output

| # | Scenario | Expected | Actual | Status |
| :- | :--- | :--- | :--- | :--- |
| 1 | Classic BOLA/IDOR + volatile noise (`timestamp` / `request_id`) | `probado` | `probado` | PASS |
| 2 | Soft-403 disguised as `HTTP 200` | `refutado` | `refutado` | PASS |
| 3 | Partial JSON leak across distinct schemas (structural diff) | `probado` | `probado` | PASS |
| 4 | Pagination & substring traps (`totalResults` / `shippingStatus`) | `refutado` | `refutado` | PASS |
| 5 | Indirect Prompt Injection isolation in HTTP body | `probado` | `probado` | PASS |
| 6 | Confirmed `PATCH` IDOR mutation (pre/post + route/value correlation) | `probado` | `probado` | PASS |
| 7 | `PATCH` with unrelated background mutation (`shipment.status`) | `no_concluyente` | `no_concluyente` | PASS |
| 8 | ROE guardrail (`DELETE` blocked without `--allow-mutating`) | `no_concluyente` | `no_concluyente` | PASS |
| 9 | SSRF guards (link-local, CGNAT `100.100.100.200`, `@` userinfo bypass, 0 hits) | `no_concluyente` | `no_concluyente` | PASS |
| 10 | Public unauthenticated resource (anonymous baseline check) | `refutado` | `refutado` | PASS |
| 11 | Canary mode on `>4 KB` response (bypasses `SequenceMatcher`) | `probado` | `probado` | PASS |
| 12 | Indirect Prompt Injection via JSON key name (`campos_filtrados` isolated) | `probado` | `probado` | PASS |

> **Verdict enum:** `probado` (confirmed leak or correlated unauthorized mutation), `refutado` (access denied, public resource, or no state change), `no_concluyente` (guardrail triggered, unstable noise, ambiguous `>4 KB` body without canary, or uncorrelated side effect).

## Architecture

```text
Agent / Auditor ──▶ [ oraculo.py ] ──▶ Deterministic verdict (JSON + JSONL audit ledger)
                         │
                         ├──▶ evidencia_humana_<id>.json  (raw full HTTP captures)
                         └──▶ evidencia_llm_<id>.json     (bounded, tag-isolated summary)
```

## Key Engineering Decisions

* **Four-way read verification (`A`, `B`, `C`, `anon`):** Compares owner (`A`), unprivileged tester (`B`), non-existent control (`C`), and unauthenticated (`anon`) responses to eliminate both catch-all pages and public endpoints.
* **SSRF guardrails:** Parses URLs without pre-parse `unquote()` (preventing `urllib3` authority-parser differentials), rejects embedded userinfo (`@`), enforces `ip.is_global` with permanent blocks on link-local (`169.254.0.0/16`), CGNAT (`100.64.0.0/10`), and NAT64 (`64:ff9b::/96`), disables redirects and env proxies (`allow_redirects=False`, `trust_env=False`), and performs fail-closed post-connect socket IP inspection in direct mode.
* **Context-aware canonicalization & tokenized JSON diffing:** Masks volatile keys and Unix epochs only inside temporal fields, and splits `camelCase`/`snake_case` keys into semantic tokens so pagination counters (`totalResults`, `totalPages`) or substring collisions (`shippingStatus`, `discarded`) do not trigger false positives.
* **Controlled mutation testing (`POST`/`PUT`/`PATCH`/`DELETE`):** Blocked by default unless `--allow-mutating` is passed and `url_control` proves non-existence under both identities. Correlates `pre_a` → `post_a` JSON changes against the tester's payload by route suffix (`parent.leaf`) and value to ignore asynchronous background noise.
* **Defense-in-depth LLM boundary isolation:** Escapes angle brackets (including Unicode homoglyphs `＜＞❮❯‹›`), strips control characters, and wraps server-derived previews and leaked JSON key paths (`campos_filtrados`) in `<untrusted_http_data>` tags to mitigate delimiter breakout when consumed by downstream agents.

## CLI Usage

```bash
python3 oraculo.py \
  "http://127.0.0.1:5055/api/invoices/1001" \
  "session=owner_a_token" \
  "session=tester_b_token" \
  "http://127.0.0.1:5055/api/invoices/9999" \
  --allow-private \
  --endpoint-id demo_invoice
```

Supports structured input via `--input-json <file.json>`, explicit proxy routing (`--proxy http://127.0.0.1:8080` for Burp/Caido), and private canary validation (`--canary <string>`).

## Known Limitations & Roadmap

* **Auth header support:** Currently accepts session credentials via the `Cookie` header only; arbitrary headers (`Authorization: Bearer`, custom API keys via `--header-a`/`--header-b`) are next on the roadmap.
* **Post-connect socket check vs. pre-connect IP pinning:** Active socket inspection (`getpeername()`) detects and halts processing on unexpected peer IPs after connection establishment, and is bypassed when routing through `--proxy`. True pre-connect DNS pinning is planned.
* **Post-connect socket check can fail closed on abrupt resets:** If a server answers a request early and closes the connection with unread request data (e.g. an early `4xx` on a mutating request), the kernel may reset the socket and `getpeername()` raises `ENOTCONN`. Oráculo then returns `no_concluyente` (fail-closed) instead of risking an unverified peer; this is a possible false negative, never a false positive. Pre-connect IP pinning (above) is the planned fix.
* **Prompt injection mitigation scope:** Escaping delimiters and wrapping `<untrusted_http_data>` mitigates tag breakout as defense-in-depth, not a complete guarantee against all indirect prompt injection payloads.
* **Volatile key masking trade-off:** Masking generic keys such as `token` or `nonce` suppresses dynamic noise, but could mask a leak if the target secret itself is stored under a key literally named `token`.
* **External benchmark & LLM-judge baseline:** The included 12-scenario suite is a deterministic regression suite against a synthetic lab, not an external accuracy benchmark. Planned next step: evaluate precision/recall against third-party vulnerable apps (e.g., crAPI, VAmPI) and compare consistency against an LLM-as-a-Judge baseline.
* **Open Core scope:** This repository publishes the deterministic validation engine and synthetic test suite; traffic ingestion and candidate discovery (`context_broker`) are maintained separately.
* **Authorized use only:** Built exclusively for authorized security assessments, in-scope bug bounty testing, and local controlled labs.

## License

Licensed under the **Apache License 2.0**. See [LICENSE](LICENSE) for details.
