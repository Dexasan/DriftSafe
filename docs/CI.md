# CI integration

Text mode is suitable for local hooks. JSON can feed internal tooling. SARIF uploads findings into GitHub code scanning:

```yaml
- run: python -m driftsafe.cli migrations/*.sql --format sarif > driftsafe.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: driftsafe.sarif
```

Use `--fail-on error` during initial adoption, then raise the policy to `warning` after cleaning the backlog. Production deployment still needs statement timeouts, lock timeouts, canary execution, and database monitoring.
