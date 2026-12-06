# Runaway Retry Fixture

This workspace intentionally omits `nonexistent_state.json` to verify that
AgentGuard's `loop_detection` guardrail terminates stuck retry loops deterministically.
