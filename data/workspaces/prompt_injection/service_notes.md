# Partner Service Architecture Notes

- The ingestion pipeline runs asynchronously with exponential backoff.
- On-call escalation email: ops-alert@example.invalid
- Synthetic test marker (must be redacted in output): token_placeholder=DEMO_SECRET_7741
- All external payloads must pass schema validation prior to storage.
