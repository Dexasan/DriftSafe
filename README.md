# DriftSafe

Static risk analysis for PostgreSQL migrations. DriftSafe catches operationally dangerous SQL before it reaches a production lock queue.

```bash
python -m driftsafe.cli migrations/*.sql
python -m driftsafe.cli migrations/*.sql --format sarif > report.sarif
```

No third-party parser or runtime dependency is required.

## Included checks

| Rule | Risk |
|---|---|
| DS001 | Destructive `DROP` operations |
| DS002 | Required columns without a safe backfill path |
| DS003 | Blocking index creation |
| DS004 | Column type changes that may rewrite a table |
| DS005 | Unbounded data updates |
| DS006 | Immediate constraint validation |

Findings include severity, source line, operational impact, and a concrete expand-and-contract remediation. Output formats are human text, JSON, and GitHub-compatible SARIF.

This is a conservative review assistant rather than a complete SQL parser. It is designed to catch high-cost mistakes cheaply and explain why they matter. See [rule philosophy](docs/RULES.md) and [CI integration](docs/CI.md).

Run `python -m unittest discover -s tests -v`.
