# Durable workers and managed provisioning

HQ accepts expensive work into PostgreSQL and returns a job identifier. The same
CATS image runs the portal and each worker under different startup commands.
No message broker is required. Runtime validation remains on the separate
validator VM; image patching remains in the existing patch-worker.

## Ownership and recovery

| Process | Work and boundary |
| --- | --- |
| portal | Authorizes and persists requests; serves status and authorized downloads. No Docker socket. |
| remediation-worker | Plans, expensive previews, source resolution, candidate orchestration, validation coordination and delivery. Calls patch-worker for image patching. |
| cleanup-worker | [Job retention and archiving](storage-retention.md). Runs scheduled previews, cleanup and requested restores against the shared job volumes. |
| export-worker | Spreadsheet, diagram, evidence and ZIP generation. Uses existing export builders; does not assemble remediation candidates a second time. |
| settings-worker | Rebuilds dependency watchlist matches after an administrator updates the list on a full deployment. |
| polling-worker | Synchronizes configured signed OCI sources in full and replica deployments. On full deployments a separate slot checks GitLab topic sources, stages encrypted snapshots for Discovery and admits eligible image scans. [GitLab topic setup](discovery-workflow.md#poll-projects-by-gitlab-topic) |
| security-data-worker | Checks KEV, EPSS, Grype and Trivy once per UTC day. A failed update leaves the installed data available. |
| provisioning-worker | Privileged SSH/Docker provisioning with the existing managed-validator operation and attempt records. Has the HQ Docker socket; exposes no HTTP port. |
| scan-worker / portal-control | Dispatches service schedules, runs image scans within the configured worker limits and ingests the results. |

The shared Jobs page projects the existing scan and provisioning records together
with the new `durable_jobs` table. List, counts and details respect current scope
permissions. Export jobs are visible only to their requester with every original
permission still present. Provisioning remains administrator controlled.

Remediation/export claims use database leases, heartbeats, claim tokens and
bounded retries (three by default). A dead worker's expired claim becomes eligible
after backoff. A stale worker cannot commit status or publish through the guarded
worker path. Remediation side effects retain domain receipts: interrupted candidate
or delivery work is safely terminalized for explicit domain retry; it is not
blindly re-published. Remote validation resumes its retained validation identifier.
Plan/export cancellation is supported before execution starts; Jobs exposes only
supported actions. Failed or cancelled plans/exports can be retried while their
attempt budget remains. Errors use sanitized diagnostics and correlation IDs.

Plans retain exact service version, execution, selected findings, and digest.
Execution still requires **Plan → Review → Confirm → Remediate → Validate → Deliver**.
Worker authorization is checked again. Retained-secret filtering and approval
checks remain in the shared remediation code. Navigation/restart does not lose
the persisted work.

## Export contract

Generation is queued for portfolio/service workbooks, Export All, purpose exports
(findings, mitigations, diagrams, SBOM, PPSM, POA&M, asset list), Helm diagrams,
portable service bundles and spreadsheet exchange. Existing downloads of already
generated scan results or retained signed delivery artifacts remain direct.

API callers receive HTTP 202 with `job_id` and `status_url`. Browser download links
redirect to `/jobs?job=<id>`. Poll `/api/v1/jobs/<id>` and follow `download_url`
after completion. Existing synchronous export clients must adopt this protocol.
Remediation plan/preview responses likewise contain a persisted job identifier
and pending state; the wizard waits for its result.

Submission captures service/version/execution identities without loading assessment
evidence. If these change before generation begins, the job fails and asks for a
new export. PostgreSQL generation uses one REPEATABLE READ snapshot, including
lazy evidence reads; template and other metadata are captured when the worker
starts. Historical exchange retains its explicitly selected version. Permissions
are checked at submission, execution, publication and download; new grants cannot
broaden a queued portfolio. Files publish by atomic rename only after completion.
Export All signing and OCI documentation retain the existing shared builders.

One cross-process export slot bounds disk contention. Completed files expire after
24 hours. Cleanup removes expired outputs and abandoned scratch directories.
An expired download returns HTTP 410; submit a new export. Default per-file limit
is 256 MiB, with a 4 GiB export directory budget and a conservative three-file-size
reservation for scratch. Linux also limits individual scratch files through
`RLIMIT_FSIZE`. Oversized exports fail with a diagnostic; increase budgets when
the deployment supports larger artifacts. Job metadata remains for audit.

## Provision without staging a release

The normal image build produces the unified CATS runtime. It does not prebuild a
final validator release. In **Administration → Validators**, enter the Ubuntu
VM's connection details, verify the SSH host fingerprint through the trust
workflow, supply SSH/sudo credentials and click **Provision**. No Build Payload
step or release directory is required.

The provisioning worker:

1. Connects with the explicitly trusted host key and checks OS, architecture,
   capacity and runtime prerequisites.
2. Resolves the immutable image ID of its own running unified CATS container
   (or configured immutable runtime) and the Kind node base configured by
   `CATS_KIND_NODE_IMAGE` in the deployment `.env` (the shipped pin when unset).
3. Acquires missing inputs only from approved internal digest references, prepares
   image archives and the isolated node recipe on demand, verifies checksums and
   records provenance. A matching verified cache can be reused.
4. Transfers assets, configures the supported container runtime from approved
   pinned packages if required, and provisions the containerized validator.
5. Configures mTLS and enrollment, runs the actual self-test and cleanup, and only
   then reports **Healthy**.

The cache identity includes runtime image, node image ID, full configured node
reference (including version tag and digest), architecture and recipe hash. Changing any of them requires preparation again. Attempts persist the chosen
runtime identity before lengthy work; retries do not silently select another
image. The existing per-validator operation guard prevents simultaneous actions.
On recovery, the worker reconciles the target and enrollment before continuing.
Provisioning uses a one-hour lease (longer than bounded external operations),
10-second heartbeats, and up to three attempts with 30/60-second retry delays.
A process death can therefore take up to an hour to reclaim safely.

SSH credentials are encrypted with `CATS_CONFIG_ENCRYPTION_KEY` and cleared from
terminal attempts. They are not placed in command-line arguments or logs. Keep
this key stable and protect the database, shared validator data and Docker host.

### Disconnected inputs

The exact unified image and pinned Kind node can already be in HQ's Docker cache.
Otherwise configure internal sources:

```dotenv
CATS_PROVISIONING_INTERNAL_REGISTRIES=harbor.internal.example
CATS_PROVISIONING_CATS_SOURCE=harbor.internal.example/cats/runtime@sha256:<digest>
CATS_KIND_NODE_IMAGE=harbor.internal.example/cats/kindest-node:v<kubernetes-version>@sha256:<node-digest>
CATS_PROVISIONING_NODE_SOURCE=harbor.internal.example/cats/kindest-node:v<kubernetes-version>@sha256:<node-digest>
```

These are configuration examples; replace the placeholders with actual immutable
identities. `CATS_KIND_NODE_IMAGE` is the expected base image, optional
version tag, and required immutable SHA256 digest. When unset or blank, the
shipped `kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5`
pin remains the default. Use the registry manifest/index digest, not Docker's
local image/config ID. To accept a different Harbor digest, change this setting;
changing only `CATS_PROVISIONING_NODE_SOURCE` does not change the expected pin.
Compose supplies this value to the runtime as `CATS_DEPLOYMENT_KIND_NODE_IMAGE`.
Existing environment files using that older name still work when
`CATS_KIND_NODE_IMAGE` is unset or blank; the new name takes precedence when set.

`CATS_PROVISIONING_NODE_SOURCE` is optional when the exact expected image is
already local. Otherwise set it to the same Harbor reference, as above, or to a
mirror with exactly the same digest. Its host (including port if applicable)
must appear in `CATS_PROVISIONING_INTERNAL_REGISTRIES`. A mismatched digest or
unapproved source is rejected even with a warm cache; there is no public pull
fallback. Local inspection must also confirm the expected repository digest.
The Docker daemon needs internal registry TLS trust. The provisioning worker
uses the existing read-only registry authentication directory through
`DOCKER_CONFIG`; configure its `config.json` for authenticated internal pulls.
`CATS_PROVISIONING_CATS_IMAGE` is normally blank (use the worker's exact image);
an override must be an immutable image ID or repository digest.

### Apply a custom Kind pin

After installing a CATS image containing this fix, update the three node-related
settings above in HQ's `.env`, then recreate these services to load them:

```sh
docker compose --project-directory . --env-file .env -f templates/compose.local.yaml up -d --force-recreate --wait portal portal-control provisioning-worker
```

The provisioning worker inherits the expected pin from the existing shared
Compose environment. A pin-only change needs no CATS image rebuild. Wait for
active provisioning operations to finish before changing it. Click **Provision**
for the target validator after recreation; an existing validator is not changed
just by editing HQ's `.env`. The existing payload builder derives and archives
the isolated node image from the verified base, records that base in the manifest,
and deploys the exact derived image as the validator runtime's node setting.
Changing the base reference, version or digest invalidates the affected cache
entry automatically; no cache deletion is needed. Optional staged payloads must
be regenerated for the new pin, or disable `CATS_MANAGED_VALIDATOR_RELEASE_SOURCE`
to return to on-demand preparation.

Use a linux/amd64 Kind node image compatible with the **Kind binary in the
selected CATS runtime**. Kind only guarantees the node images published with that
Kind release; see [Kind node image compatibility](https://kind.sigs.k8s.io/docs/design/node-image/).
Preparation probes the exact runtime's `kind version` and node's `kubeadm version`,
checks a conventional `vX.Y.Z` tag against kubeadm, and rejects an unsupported
isolated-network entrypoint. These checks do not prove that every Kind/Kubernetes
pair works: the existing deployed self-test creates a real cluster using the
bundled binary and selected derived node, deploys the test workload, and verifies
cleanup before reporting **Healthy**. A failure leaves provisioning failed and
reports the relevant check. For Kind creation failures, check VM resources and
select a node image published for the bundled Kind release, or rebuild CATS with
a compatible Kind binary and provision again. No second payload builder or
alternate provisioning flow is required.

For targets without Docker 28+, configure
`CATS_PROVISIONING_INTERNAL_PACKAGE_HOSTS` and
`CATS_PROVISIONING_DOCKER_PACKAGES`. The latter is a JSON object keyed by
`ubuntu-22.04-amd64` or the supported target Ubuntu version, with a list of
`{"url":"https://packages.internal.example/path/package.deb","sha256":"<64 hex>"}`
records covering Docker and its full dependency closure. HTTPS redirects and
URL credentials are rejected. Packages are fetched into the managed cache,
verified, transferred, and checked with `dpkg --dry-run` before installation.
There is no public APT fallback. A target with suitable Docker installed needs
no package catalog. Missing images/packages report the missing dependency and
supported acquisition path before installation modifies the target.

The archive/package cache defaults to 32 GiB with seven-day expiry and stale
preparation cleanup after two hours. Set `CATS_PROVISIONING_CACHE_MAX_BYTES` for
larger runtimes. Docker image/build storage is separate from this archive budget:
monitor the daemon filesystem and provision host capacity for it. Preparation is
serialized through a cache lock. Probe containers have explicit 0.5 CPU, 256 MiB
and 64 PID limits; the isolated node recipe only copies its pinned entrypoint
(no build-time workload execution). The final self-test runs on the validator VM
under the existing strict runtime resource controls.

Existing verified staged releases remain supported through the optional
`CATS_MANAGED_VALIDATOR_RELEASE_SOURCE` bind mount. Leave it blank for automatic
on-demand preparation. The legacy build script flag `--prepare-validator-release`
is optional; it is not part of the normal managed flow.

## Upgrade an existing installation

Review the [job retention defaults](storage-retention.md) before starting the new cleanup worker. The first scheduled run previews the policy. Subsequent runs can remove eligible files from existing volumes.

Back up PostgreSQL and the existing encryption key. Upgrade the image and Compose
files together, preserving your environment values and existing volumes. Add the
worker services and their named volumes from this revision. Remove the old
mandatory staged-release setting unless deliberately retaining that path.

```sh
# Select the newly built/imported image in the existing .env first.
docker compose --project-directory . --env-file .env -f templates/compose.local.yaml config --quiet
docker compose --project-directory . --env-file .env -f templates/compose.local.yaml up -d --force-recreate --wait portal portal-control oci-proxy discovery-worker scan-worker patch-worker remediation-worker risk-worker security-data-worker settings-worker polling-worker export-worker cleanup-worker provisioning-worker
docker compose --project-directory . --env-file .env -f templates/compose.local.yaml ps
docker compose --project-directory . --env-file .env -f templates/compose.local.yaml logs --tail=100 discovery-worker remediation-worker security-data-worker settings-worker polling-worker export-worker cleanup-worker provisioning-worker
```

Discovery uses the same `CATS_IMAGE`. Its image must contain any newly enabled
feature, and changes to its environment settings require recreating `discovery-worker`.

Portal startup creates the new job table and applies additive provisioning-attempt
columns. New workers wait for portal health. No manual data migration or scan-job
conversion is needed. Preserve `validator_payloads`; new `validator_data` stores
shared managed-validator state/cache and `export_jobs` stores worker outputs.
Do not use `down --volumes` during an upgrade. If a prior deployment stored custom
validator state only in a container's `/app/data`, copy it into the persistent
volume before replacing that container.

| Worker | Concurrent work | CPU | Memory | PIDs | Database pool |
| --- | --- | --- | --- | --- | --- |
| remediation-worker | `CATS_REMEDIATION_WORKERS` (default 1) | 1 | 2 GiB | 256 | 2 main + 2 background at one worker; otherwise `2*workers+2` background; no overflow |
| cleanup-worker | 1 storage operation | 1 | 1 GiB | 96 | 2 main + 2 background, no overflow |
| export-worker | 1 shared export slot | 1 | 1 GiB | 128 | 2 main + 2 background; no overflow |
| settings-worker | 1 watchlist job | 1 | 1 GiB | 128 | 2 main + 2 background, no overflow |
| polling-worker | 1 OCI sync plus 1 GitLab poll or intake on full deployments. Replicas run OCI only. | 1 | 4 GiB | 128 | 2 main + 4 background on full deployments, 2 + 2 on replicas, no overflow |
| security-data-worker | 1 source update | 1 | 2 GiB | 128 | 2 main + 2 background, no overflow |
| provisioning-worker | 1 per process; per-validator exclusion | 1 | 2 GiB | 256 | 2 main + 2 background; no overflow |

The web portal has 2048 CPU shares. The settings and polling workers each have
256 shares, so Linux gives interactive work more CPU time during contention.
Their CPU and memory ceilings can be set with `CATS_SETTINGS_CPUS`,
`CATS_SETTINGS_MEMORY`, `CATS_POLLING_CPUS`, and `CATS_POLLING_MEMORY`.
The polling worker holds temporary registry credentials in a 64 MiB tmpfs.
It verifies signed content on its own disk-backed Docker volume. Allow space
for the largest signed evidence archive plus its signature. Each verification
removes its scratch directory, and restarting the worker clears interrupted
verification directories before it claims another job.
Deploy the worker containers alongside the updated portal. Work queued while
a worker is stopped is available for it to claim when it restarts.

Compose exposes `CATS_REMEDIATION_CPUS`/`CATS_REMEDIATION_MEMORY`,
`CATS_EXPORT_CPUS`/`CATS_EXPORT_MEMORY` and
`CATS_PROVISIONING_CPUS`/`CATS_PROVISIONING_MEMORY` settings.
New workers use 30-second shutdown grace periods. Remediation/export queue capacity
defaults to 200 and their leases to 120 seconds (`CATS_JOB_QUEUE_CAPACITY`,
`CATS_JOB_LEASE_SECONDS`). Budget the existing scan/patch engines, Docker child
workloads and database in addition to these processes. Do not scale provisioning
workers without capacity planning; host-level Docker work shares the portal VM.

### Concurrent scans and image patches

The scan and remediation limits are separate. Raising `CATS_SCAN_CONCURRENCY`
does not increase patch capacity. To allow five scans and five durable patch or
remediation jobs in the existing containers, set these values in the deployment's
`.env` after upgrading the application image and Compose file together:

```dotenv
CATS_SCAN_CONCURRENCY=5
CATS_REMEDIATION_WORKERS=5
CATS_CANDIDATE_VERIFICATION_CONCURRENCY=5
```

Recreate the affected services with
`docker compose --project-directory . --env-file .env -f templates/compose.local.yaml up -d --force-recreate --wait scan-worker patch-worker remediation-worker`.
These are two independent ceilings, allowing up to ten jobs across those queues.
The remediation limit includes campaign image patches, plans, verification,
delivery and other remediation work; it is not five additional slots for each
kind. A single legacy remediation job still processes its image list in order;
independent campaign image jobs can use the concurrent slots. The worker claims
only free slots, retains a separate lease for each active job, and finishes active
handlers on graceful shutdown. Expired leases remain recoverable after forced
termination.

`CATS_REMEDIATION_WORKERS` accepts 1 through 32 and defaults to 1. Threads share
the existing remediation container's CPU, memory and PID limits; those limits and
the scan container limits are not multiplied or raised. Concurrent work shares
those budgets, so available memory and CPU can reduce throughput. Existing patch
engine and Docker child-workload resource settings are unchanged and must still
be included in the host's total budget.

The remediation process reserves 12 background database connections at five
workers, plus its existing two main connections. Leave
`CATS_REMEDIATION_DB_POOL_SIZE` blank for automatic sizing, or set an explicit
value at least `2*workers+2` when concurrency exceeds one (minimum 2 at one).
An undersized or invalid override fails startup. Overflow is disabled so the
connection budget remains bounded. The direct worker launcher also validates
`CATS_DB_BACKGROUND_POOL_SIZE` when supplied; the remediation-specific setting
takes precedence. Other background services retain their existing pools.

Compose defaults candidate verification capacity to `CATS_REMEDIATION_WORKERS`
when supplied, or 2 when both concurrency settings are unset. An explicit smaller
candidate limit can reject simultaneous verifications as busy; match or exceed
the intended remediation capacity. For direct launches outside Compose, set the
candidate limit explicitly on `app.patch_service`. `CATS_PUBLIC_WORKERS` controls
the separate legacy/public patch request pool in the portal (default 2); it does
not change durable remediation capacity. Set it separately if that route also
needs five slots, and recreate `portal` to apply it. Existing saved/live settings
are not changed by upgrading the code.

## Verification scope

`portal/tests/test_durable_jobs_postgres.py` is an opt-in real PostgreSQL test
using a disposable schema (`CATS_TEST_POSTGRES_URL`). It verifies eight competing
claims, recovery receipts and stale-owner fencing. The remaining durable-job,
remediation, export and provisioning suites exercise permission revocation,
source drift, restart boundaries, artifact completeness and failure diagnostics.
On the local Docker Desktop daemon (29.6.2), on-demand preparation used the
already cached exact unified CATS image and pinned Kind base without network
access. Fresh preparation completed in 97.53 seconds; fully verified cache reuse
completed in 23.09 seconds. The disposable real-runtime smoke then finished
VERIFIED: actual Helm installation passed, the release was DEPLOYED, its one
expected pod became Ready, and cluster/network cleanup completed. Public egress
was blocked by the runtime container's network-none setting and the node's
verified isolated internal bridge. This exercised the Docker 29 empty-port
compatibility fallback using trusted clients inside the owned node. An initial
fixture under /tmp hit Docker's tmpfs copy visibility limitation; the successful
run used persistent /var/lib storage, matching managed provisioning. No dedicated
SSH target was supplied, so offline Docker package installation, target enrollment
and the complete remote readiness workflow still require deployment validation.
The Desktop smoke disabled node resource enforcement for this disposable fixture;
it does not verify configured production CPU, memory and PID enforcement.

The complete backend run recorded 2,448 passes, 15 skips and one obsolete
preflight-message assertion already loaded before its correction. The corrected
case passed separately; the bootstrap/provisioning selection passed 46 tests.
The Docker 29 isolated-port compatibility correction passed 92 deployment and
isolation tests, including its new regression case. The frontend suite passed
all 274 tests across 45 files, and the production build passed. Both Compose
configurations and PowerShell build-script syntax checks passed.
Two opt-in tests also passed against a real disposable PostgreSQL server:
the concurrent lease/recovery test described above and an export snapshot test
with a second connection changing source metadata and evidence during generation.
The generated archive retained its original, internally consistent snapshot.

Synthetic fixtures containing 95 charts and 1,700 findings measured about 8 ms
for remediation enqueue plus preview and 10 ms (12 SQL statements) for export
admission on the development machine. These are request-boundary measurements,
not production benchmarks or full export timings. The remediation worker then
generated the fixture's complete 95-chart, 1,700-finding plan. Linux file-size
enforcement and a full multi-worker Ubuntu deployment remain deployment checks;
Windows unit tests do not establish those operating-system guarantees.


### Local SQLite deployments

Compose uses PostgreSQL. If you run the portal and workers directly against
a SQLite file on the same host, set `CATS_SQLITE_WAL=true` in the portal
environment and restart the portal to enable write-ahead logging. With WAL,
dashboard reads can continue while a worker commits watchlist matches. Leave
the option unset to preserve the database's current journal mode. Enable it on
a local filesystem that supports SQLite shared memory. The setting persists
in the database after you remove the environment variable.

For a live backup, use the SQLite backup API. For a file copy, shut down
the portal and workers cleanly and close all database connections first so
SQLite checkpoints committed WAL data.
