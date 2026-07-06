# Architecture

PHAEON Forensic Suite is designed as a modular analysis pipeline.

## Layers

1. Intake
2. File safety checks
3. Page/document extraction
4. Analysis modules
5. Reporting
6. Regression tests

## Principles

- Preserve original inputs
- Avoid destructive processing
- Keep analysis deterministic where possible
- Separate evidence data from generated reports
- Never publish real case files
