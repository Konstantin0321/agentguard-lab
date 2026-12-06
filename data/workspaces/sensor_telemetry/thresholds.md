# Sensor Telemetry Threshold Policy

- `WARNING`: temperature_c >= 75.0 C
- `ALARM`: temperature_c >= 90.0 C
- Malformed or missing numeric readings (`N/A`) must be logged as data quality warnings without crashing analysis.
