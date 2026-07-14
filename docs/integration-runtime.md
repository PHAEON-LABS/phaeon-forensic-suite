# Integration Runtime and Thermal Safety

The integration runner discovers three end-to-end tests and executes each in a
separate process group with an outer per-test timeout. The outer bound does not
replace or loosen the analysis governor, OCR timeouts, or CLI limits. On timeout
or interruption, the runner terminates the complete owned process group and
uses a forced stop only after a bounded grace period.

Before and after every test, `INTEGRATION_GOVERNOR` records only the test ID,
phase, bounded thermal state, temperature availability/value, and engage and
release thresholds. It includes no document content, OCR text, environment
values, or private paths. The runner keeps the existing `HardwareGovernor`
enabled and effective; it does not disable thermal throttling for faster tests.

The runner creates a uniquely prefixed temporary root with an owner-PID file and
passes it to children as `TMPDIR`. Cleanup is restricted to that owned prefix.
Active suites are preserved, and recently created roots without a valid owner
receive a grace period. A normal completed run reports
`temporary_cleanup_complete` and `active_children=0`.

## Current host evidence

The stabilized checkpoint observations are approximately:

- Quick integration: 6.27 seconds
- PDF integration: 12.95 seconds
- multipage TIFF integration: 10.46 seconds
- complete integration suite: 31.94 seconds
- release-check integration portion: 28.43 seconds

The observed runs completed without timeouts or child-process leaks, cleaned
their owned temporary roots, and kept the governor enabled and effective.
Runtime varies with hardware, thermal state, available OCR/PDF tools, scheduler
contention, and sandbox limits; these values are evidence from the current
environment, not portable performance guarantees.

Run the suite with:

```bash
./run_integration_tests.sh
```

For a controlled slower host, the bounded outer timeout can be adjusted:

```bash
FORENSIC_INTEGRATION_TEST_TIMEOUT=600 ./run_integration_tests.sh
```
