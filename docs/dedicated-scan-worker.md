# Dedicated scan worker

The Portal accepts submissions, stores durable jobs and immutable input envelopes in PostgreSQL and its artifact volume, and ingests authoritative evidence. `scan-worker` acquires declared sources and runs scanner phases outside the Portal. Remediation candidate Helm lint/render and Trivy config verification run in `patch-worker`, with a separate attempt identity and input digest. Missing, invalid, or unrelated candidate evidence blocks validation. Schrödinger deployment validation remains a separate workflow.

## Deploy and isolate

Build the unified image with the release workflow. Deploy `portal`, `portal-control`, `patch-worker`, and `scan-worker` from the same image version; `build.ps1` recreates and checks all four. Set a distinct random `CATS_SCAN_WORKER_TOKEN` of at least 32 ASCII characters, without example/placeholder text. Protect environment files and retain the existing encryption key during upgrades.

`portal-control` runs `app.scan_control` on port 8001 with no published host port. Only this listener exposes `/internal/scan-worker`; the public Portal listener does not mount the worker protocol. The worker uses `http://portal-control:8001` on internal `scan_control`, plus `scan_egress` for acquisition. It has no database credentials, Docker socket, or membership in the default database network. The control listener also joins the default network for PostgreSQL. Compose networking does not provide an egress destination allowlist: enforce registry/chart destinations and private infrastructure restrictions on the deployment host.

The worker is a root control broker with a read-only root filesystem, `no-new-privileges`, all capabilities dropped except `SETUID`, `SETGID`, `CHOWN`, and `KILL`. KILL lets the broker terminate its scanner process groups after dropping their privileges. Scanner and acquisition subprocesses drop to a separate attempt UID/GID, starting at 10002, with private workspace permissions. Concurrent attempts use distinct UIDs. Worker bearer tokens, database configuration, encryption keys, and patch-worker credentials are removed from scanner environments. Linux container probes verified the scanner UID, zero effective capabilities, and process-group termination; the container broker itself runs as root. Target-host acceptance is still required.

Before direct Compose deployment, create the configured registry-auth directory. Set `CATS_SCAN_REGISTRY_AUTH_SOURCE` to an absolute existing directory to avoid Compose-relative path ambiguity. `build.ps1` creates an absent directory and checks that it is a real directory and that an optional `config.json` is valid JSON. Compose mounts it read-only below the image's root-owned mode-0700 `/run/cats-scan-control` directory and disables automatic bind-path creation. This protected parent prevents scanner users from bypassing per-job credential selection even when the host files are world-readable. Rebuild the image and update Compose together when upgrading this mount layout. An empty directory supports public sources. Use pull-only registry credentials scoped to approved repositories in Docker `auths`; site-wide credential helpers are not copied to attempts.

Only authenticated service scans with the required service permission receive the service credential policy. The broker copies credentials only for registry hosts explicitly referenced by that attempt. Other scans receive an empty auth directory. Anonymous submissions are disabled by default (`CATS_SCAN_ALLOW_ANONYMOUS=false`); if deliberately enabled, they cannot use service credentials and require a job capability for access. Owned jobs require owner or service authorization for status, cancellation, artifacts, and downloads.

The worker uses a stable `CATS_SCAN_WORKER_ID` (default `scan-worker`). A single shared token is bound to this identity. For multiple workers or rotation, configure `CATS_SCAN_WORKER_CREDENTIALS` on the control listener as a JSON mapping from worker ID to `current` and optional `previous` tokens; each worker uses its own ID and token. Remove the previous token after the overlap window. Deploy across hosts only with protected transport and a restricted control network.

### Registry access preflight

For default rootful Docker deployments, the host registry-auth directory and `config.json` should be owned by `root:root`, with directory mode `700` and file mode `600`. With user namespaces, use the mapped broker UID. The worker deliberately lacks capabilities that bypass file permissions. Do not make credentials world-readable or add capabilities to work around access errors.

Before replacing containers, check access using the new image and the actual Compose mount:

```bash
docker compose --project-directory . --env-file .env -f templates/compose.local.yaml run --rm --no-deps --entrypoint /opt/cats-venv/bin/python scan-worker -m app.scan_worker --check-registry-auth
```

For an existing container:

```bash
docker compose --project-directory . --env-file .env -f templates/compose.local.yaml exec -T scan-worker /opt/cats-venv/bin/python -m app.scan_worker --check-registry-auth
```

Substitute your deployment's service name if it uses `scan_worker`. The check reads and validates the configuration without printing credentials or changing host permissions. An absent `config.json` permits anonymous pulls. The local `build.ps1` runs this preflight before replacing services.

Container recreation preserves host file ownership, but credential rotation, `docker login`, file replacement, or a new host can change it. Repeat the check after those operations. The worker also checks at startup and logs an actionable error while keeping public scans available. Service scans recheck access; configuration failures appear in the job error and debug log even when the scanner has not started.

## Controls and storage

| Setting | Compose/default value | Purpose |
| --- | --- | --- |
| `CATS_SCAN_CONCURRENCY` | 2 | Active attempts per worker process |
| `CATS_SCAN_LEASE_SECONDS` | 90 | Lease renewed approximately every third of the interval |
| `CATS_SCAN_JOB_TIMEOUT` | 10800 in Compose; 3600 for a direct worker with no setting | Whole attempt deadline in seconds |
| `CATS_SCAN_QUEUE_CAPACITY` | 100 | Nonterminal admission bound |
| `CATS_SCAN_ANONYMOUS_QUEUE_CAPACITY` | 10 | Anonymous bound, capped below total capacity to reserve an authenticated slot |
| `CATS_SCAN_PREPARATION_TTL_SECONDS` | 900 | Expiry of interrupted preparation reservations |
| `CATS_SCAN_MAX_ATTEMPTS` | 3 | Maximum claimed attempts |
| `CATS_SCAN_DISK_BYTES` | 21474836480 | Application workspace/transfer budget |
| `CATS_SCAN_CPUS` / `CATS_SCAN_MEMORY` / `CATS_SCAN_PIDS` | 2 / 4g / 256 | Container limits |
| `CATS_SCAN_TMP_BYTES` | 536870912 | Incidental `/tmp` tmpfs size |
| `CATS_SCAN_SCANNER_UID` / `CATS_SCAN_SCANNER_GID` | 10002 / 10002 | Base scanner identity |
| `CATS_SCAN_RETENTION_DAYS` | 3 in Compose | Initial public scan window. Edit the saved policy in [Storage](storage-retention.md). The legacy cleaner defaults to 30 days when unconfigured. |
| `CATS_SCAN_CLEANUP_BATCH_SIZE` | 20 | Maximum terminal jobs cleaned per maintenance pass |

Large artifact temporary files use the persistent `/var/lib/cats-scan` disk workspace; `/tmp` is a small noexec tmpfs for incidental tools. Input and result envelopes are plain tar despite legacy `.tar.gz` filenames, avoiding compression work in the Portal. Submission preparation has a bounded two-thread pool; evidence upload writes, hashing, and unpacking run off the async request thread. Capacity exhaustion returns a busy response. A local 300 MiB preparation benchmark measured 1.091 seconds with a worst concurrent health response of 3 ms; this excludes network upload and scanner execution. See the [architecture review](scan-worker-architecture-review-2026-10-09.md) for evidence, limitations, and remaining deployment checks.

The application disk budget is a periodic/transfer check, not a filesystem quota. Provision a host volume quota for a hard bound. Account for source envelopes, extracted artifacts, evidence, per-attempt database snapshots, concurrent attempts, and retained Portal jobs. Candidate verification has a separate bounded patch-worker queue (default 2), timeout, and retained-attempt cap; failed/restarted attempts do not fall back to Portal scanning. Its default cleanup retention is one hour, capped at 128 retained attempts.

The scan pipeline completes inventory and image configuration checks for each
image before releasing its downloaded OCI and converted Docker archives. Later
phases consume the retained SBOMs and configuration evidence, without downloading
the image again. SBOM-only jobs skip the Docker conversion. Archive space therefore
tracks the image currently being processed rather than the sum of every registry
image in the inventory. Uploaded inputs, reports, tool scratch space and pinned
databases still count toward the attempt budget; a single large image can still
exceed it. Concurrent attempts each need their own working space.

Disk-budget failures report the active phase, measured workspace bytes and
`CATS_SCAN_DISK_BYTES` limit. Docker's cumulative block I/O counters are not current
disk occupancy. Increasing the budget alone does not fix retained archives or
unreaped processes. The shared action supervisor and worker container init handle
process cleanup; see [worker isolation](../deploy/worker-isolation.md).

## Offline intelligence and trust

Policy and Grype/Trivy source volumes are mounted read-only in the scan worker. Security-data refresh/import stages and validates complete databases, publishes a hashed immutable generation, and atomically switches the current pointer. An attempt copies and verifies its selected generation into private writable caches; scanner database/policy auto-updates are disabled. Refresh does not mutate a running attempt. Later attempts select the new generation. Published generations are retained by import; plan their disk lifecycle separately from job cleanup.

Provenance records database identity and metadata, tool versions, resolved image digests where available, and timestamps. A generation replaced during execution is marked superseded. Legacy baked databases are hashed and marked unversioned; unavailable or invalid metadata is recorded explicitly. Do not interpret missing metadata as current intelligence.

Uploaded image archives require no Docker daemon. Private OCI images and declared Helm charts still require reachable sources, scoped credentials, and suitable trust. Submission CA bundles are passed to tools. `HELM_ALLOW_NETWORK=false` remains the default for dependency operations; declared chart acquisition is a separate worker step. Offline import and private OCI behavior must be checked with the actual deployed tools and database schema versions.

## Recovery and retained evidence

PostgreSQL preserves jobs, ownership, attempts, input digests, and leases across Portal/control restarts. Every claim has a fresh attempt ID/token bound to its worker. Stale, expired, cancelled, or unrelated attempts cannot submit evidence. A transient heartbeat transport failure retries within the current lease; an explicit fence rejection or lease deadline stops the scanner process group. Cancellation through `POST /api/public/jobs/{job_id}/cancel` becomes effective on worker detection, rather than instantaneously. Shutdown and whole-attempt timeout also terminate the process group.

Acquisition, timeout, storage, transfer, and infrastructure failures can retry with bounded backoff up to the attempt limit. Registry authorization, scanner execution, invalid output, evidence integrity, and ingestion failures are terminal. Failure history retains sanitized diagnostics and a bounded log tail; terminal ingestion/required-phase failures retain received evidence for review. Expired claims recover with fresh attempts. Review terminal errors and submit a new job after correcting their cause.

The Portal verifies result identity, input digest, checksums, allowed paths, scanner exit status, and immutable image identity. Identical completed transfers are duplicates; conflicting replacements are rejected. Evidence is persisted before authoritative ingestion. PostgreSQL advisory locking coordinates ingestion, and existing execution identities prevent replay. The cleanup worker treats job files and standalone history separately. It protects execution and image references, definition context and ingested jobs. Unlinked service workspaces have their own retention rule. Orphan directories containing output are retained conservatively; only eligible incomplete orphan staging is reconciled. Preserve PostgreSQL and artifact backups together before retention expires.

Worker temporary attempt directories are removed after execution. Forced termination may leave incomplete directories; clean only confirmed inactive paths after stopping the worker. Do not remove database generations during job cleanup. The configured readiness check uses a recent successful control claim or valid attempt heartbeat, including an empty queue response. It detects prolonged control/authentication failure but does not prove scanner/tool readiness.

## Target-host validation checklist

Record image IDs, host/engine versions, configuration, fixture digests, timestamps, and observed results. Run against a disposable or approved deployment with representative artifacts:

- Render both supported Compose configurations and verify no published control port, network membership, broker capabilities, read-only root, auth bind, workspace paths, and limits. Verify the public listener returns no worker protocol and wrong/missing/rotated worker credentials fail as expected.
- Run actual bundled Syft, Grype, Trivy, Helm, and image acquisition tools on representative images, a large image archive, manifests, and Helm charts. Confirm scanner UID separation, child environment isolation, noexec behavior, actual tools' cache/lock permissions, and meaningful missing-tool/phase failures.
- Exercise authorized private OCI image and Helm pulls with a private CA; verify anonymous and unrelated jobs cannot obtain registry credentials, and credentials never appear in artifacts or logs. Test denied registry access without automatic authorization retries. Verify host DNS, routing, and firewall restrictions.
- Import compatible Grype/Trivy databases offline, scan without database network access, refresh while another scan is active, and verify pinned identities, superseded status, later-generation selection, and malformed-import rejection. Measure snapshot disk use and generation retention.
- Restart Portal, control listener, and worker independently with queued/running/received jobs. Test lease expiry, bounded retries, duplicate upload, stale result rejection, ingestion replay, process-group shutdown, cancellation during acquisition/scanning/transfer, and candidate-worker restart/failure. Use PostgreSQL for concurrent claim/advisory-lock checks.
- Fill queue/preparation capacity and constrain disk. Verify rejection/recovery and terminal failure evidence. Confirm retention removes only eligible evidence. Observe actual CPU, memory, PID, tmpfs, filesystem quota, and cleanup behavior with concurrent attempts.
- Compare Portal request latency and responsiveness during representative uploads, scans, and evidence transfer against an idle baseline. Record throughput, peak disk/memory, queue age, cancellation delay, and end-to-end deadline behavior. A healthy container or passing unit suite is insufficient performance evidence.

Local regression checks include simulated failure cases, PostgreSQL integration, and separate disposable Linux-container checks with bundled tools. The completion report records the precise checks and outcomes. Compose rendering and syntax checks establish configuration consistency. Target Ubuntu deployment, private OCI, production offline import, firewall enforcement, representative resource limits, and latency still require target-host evidence.

## Upgrade and rollback

Back up PostgreSQL and Portal artifact volumes together. Stop admission and finish or cancel active scans before replacing all four application services with the same image version. Existing in-memory jobs from an older deployment are not automatically migrated; complete or resubmit them. Retain named volumes, registry-auth configuration, and encryption key.

At worker startup, the broker recovers ownership of its existing workspace and heartbeat/readiness files using only its retained CHOWN capability. Existing readiness timestamps remain unchanged until successful control-plane contact. This supports volumes created by the former UID 10001 worker without adding DAC or FOWNER privileges.

For rollback, stop admission and workers first, preserve evidence/backups, and select the previous image and Compose configuration together. Older Portal versions may not service durable jobs; reconcile or resubmit them explicitly. Normal submission routes do not invoke the legacy Portal scanner. The legacy Portal scanner is disabled unconditionally, including when `CATS_ENABLE_LEGACY_PORTAL_SCANNER` is set.
