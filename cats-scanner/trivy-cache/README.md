# Disconnected Trivy builds

For a disconnected local build, omit the `TRIVY_DB_REFRESH` argument and
place the reviewed schema 2 database files under this directory.

```text
db/trivy.db
db/metadata.json
```

The build validates these two files and runs an offline scan. A nonempty
`TRIVY_DB_REFRESH` forces a fresh download from official sources and ignores
the local seed. Configuration scans use the checks embedded in Trivy.
