# Performance smoke testing

SecureFlow includes a bounded latency smoke script for a disposable local API.
It is a regression signal, not a load certification, production SLO, or capacity
claim. Run it only against a loopback development stack; the script rejects
remote targets and caps both requests and concurrency.

Start the API, then run:

```powershell
python scripts/performance_smoke.py --base-url http://127.0.0.1:8000 --requests 40 --concurrency 4 --p95-max-ms 500
```

The script exercises `GET /healthz`, reports median/p95 latency, returns a
nonzero status when the configured p95 budget is exceeded, and never prints an
optional `SECUREFLOW_PERF_BEARER_TOKEN`. It avoids ingesting data or triggering
connectors.

Before selecting a production latency budget, perform an approved environment-
specific load test that includes PostgreSQL, identity, encrypted evidence,
gateway rate limiting, connector workers, object/KMS storage, monitoring, and
expected multi-tenant query shapes. Capture the exact infrastructure, data size,
concurrency, duration, error budget, and results with the release evidence.
