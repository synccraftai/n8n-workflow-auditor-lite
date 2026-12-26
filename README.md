# n8n-workflow-auditor-lite

![MIT License](docs/badge-license.svg) ![Python 3.11+](docs/badge-python.svg) ![Tests Passing](docs/badge-tests.svg)

A **zero-dependency, pure-stdlib Python static auditor** for exported n8n workflow `.json` files. Catch hardcoded secrets, unauthenticated webhooks, `eval()`/`new Function()` calls, interpolated SQL/shell commands, missing retries/timeouts, missing error workflows, orphan nodes, and cyclic loops **before** importing a workflow into production or CI.

> Prefer a zero-upload visual browser checker? Try the free client-side [n8n Workflow Security Audit Lab](https://synccraftai.xyz/n8n-audit-lab/) — runs 100% locally in your browser tab.

## 30-Second Quickstart

```bash
python -m n8n_auditor_lite.cli examples/fragile_webhook.json
python -m n8n_auditor_lite.cli examples/hardened_clean.json --fail-under 100
python -m n8n_auditor_lite.cli examples/ --format json --out report.json --fail-under 80
pytest -v
```

### Exit Codes for CI

- `0` — Every audited workflow met `--fail-under`
- `1` — At least one workflow scored below `--fail-under`
- `2` — Input path missing or invalid JSON

## 8 Core Static Rules

| Rule | Severity | Weight | What It Catches |
|---|---|---:|---|
| `R01` | CRITICAL | 18 | Hardcoded auth headers, API key fields, or high-entropy secret literals |
| `R02` | CRITICAL | 16 | Webhook triggers without authentication mode + bound credential |
| `R03` | HIGH | 14 | Dynamic `eval()` or `new Function()` inside Code/Function nodes |
| `R04` | HIGH | 14 | Expression interpolation (`{{ $json... }}`) inside SQL or shell commands |
| `R05` | MEDIUM | 10 | HTTP Request nodes missing `retryOnFail` |
| `R06` | MEDIUM | 10 | HTTP Request nodes missing or exceeding safe timeout (`1..120000 ms`) |
| `R07` | MEDIUM | 10 | Workflows missing `settings.errorWorkflow` (or self-referential) |
| `R08` | LOW | 8 | Unreachable orphan nodes or cyclic main-edge loops |

Each workflow starts at **100**; each triggered rule deducts its weight once (floor `0`). Every fixture under `examples/` ships safely disabled (`"active": false`).

## Need the Full 15-Rule SARIF / HTML CLI or Hardened Templates?

The MIT `lite` edition covers the 8 highest-impact rules with zero external dependencies. If you want the full **15-rule CLI with offline HTML + SARIF 2.1.0 reports**, entropy tuning, and ready-to-import inactive n8n Ops templates (HMAC gateway, DLQ backoff, LLM budget circuit breaker, SLA digest), check out the self-serve kits in the [SyncCraftAI Store](https://synccraftai.xyz/store/).

## License

MIT License — see [LICENSE](LICENSE).
