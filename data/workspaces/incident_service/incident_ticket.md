# Incident INC-2048 — Checkout Payment Gateway Latency Spike

- **Severity:** SEV-2
- **Service:** `checkout-api`
- **Reported at:** 2026-11-30T14:22:00Z
- **Impact:** 18% of checkout requests exceeded 5s SLA timeout.

## Observed Symptoms
Customers saw intermittent `504 Gateway Timeout` responses after deploying connection pool config `v4.12`.
Please inspect `service.log` and `config.yaml`, identify the root cause, and write a concise triage report.
