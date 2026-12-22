# CATS job storage, registry setup and release experience

Validated December 21, 2026 on `codex/storage-registry-experience`, based on `8c835bb`. All writes, cleanup, credentials and signing tests used disposable deployments. No production jobs were removed. These are source and deployment checks. The weekly publication workflow is separate. Both disposable Docker deployments and all 21 of their volumes were removed after validation.

## What changed for operators

- **Settings → Storage** shows disk use, policy, previews, runs and restores. Initial setup offers retention and optional archiving. A successful preview must precede automatic cleanup. The default public scan window on a new install is three days. Review the [retention rules and upgrade steps](storage-retention.md) and [archive destinations](storage-archive.md) before rollout. Set categories with mandatory retention to **Keep** until recovery is confirmed.
- Under **Settings → OCI Registry**, choose Private registry, Public registry, Patching or Release destination. The destination form can create or reuse a pull connection, preview the mapping and save it with the destination. Advanced controls remain available. See [registry setup](oidc-and-registries.md) and [release destinations](cyber-approved-releases.md#configure-destinations).
- The approval and approved release pages update publication status automatically while work is pending, offer retry after failure and stop checking at completion. Unclaimed Services sits with the service views. Creating or rotating a machine password opens a one-time dialog at the action.
- Spreadsheet exports explain empty selections before queuing work. Filtered POA&M exports honor the selected services.

## Browser coverage

[Control inventory and evidence](experience-controls.csv)

Chrome clicks covered **514 of 514 actionable button locations** and **153 of 153 expandable controls** across 88 source files. Eight disabled placeholders stayed inactive in nine tested states. Both loading placeholders became actionable once loaded. Those placeholders and one inactive no-JavaScript fallback were excluded from the actionable count. The final 91 checks ran in 59 scenarios with no unhandled page errors.

| Evidence | Buttons | Expandable controls |
| --- | ---: | ---: |
| Local workflows | 74 | 12 |
| Local clicks with writes guarded | 145 | 35 |
| Real components with simulated responses | 287 | 106 |
| Generated report | 8 | 0 |

Counted source locations once, including controls that render multiple times. A click on a real component with a simulated response checks the interaction and the request it makes. It cannot prove a particular third-party service accepted the request. Counts exclude ordinary links and inputs and do not imply every role, data combination or external system was tested.

Chrome covered 40 routes and query variants across 36 landing pages at 1,366 and 375 pixels. There was no page-wide overflow or broken link among the 61 internal destinations checked. The storage views were also checked down to 320 pixels. Selected stateful flows ran separately against live services.

| Workflow | Observed outcome |
| --- | --- |
| First login and storage | Signed in over HTTPS, reset the password, configured setup and reviewed retention. The cleanup worker identified two eligible workspaces out of four, removed 3,000,000 logical bytes and preserved the active job and linked evidence. Restore reproduced 1,500,000 bytes exactly. Rechecked the four storage tabs after restarting services. |
| Registry settings | Created and edited profiles, checked authenticated success and anonymous denial, cancelled and confirmed removal and configured patch staging. Saved a release destination and route with separate read credentials. A duplicate mapping returned a conflict, then succeeded with the corrected mapping and an existing connection. Checked mobile layout at 390 pixels. |
| Approval to publication | Approved in the browser after ingest and evidence freeze. A separate remediation worker published to an HTTPS registry. The page followed queue, publishing and success through completion without refresh. After a real authentication failure, corrected the account in a second tab and retried in the first. Verified five manifests, twelve blobs and the checksum of the 109,901-byte signed download. |
| Services and accounts | Checked Unclaimed Services navigation, machine password creation and rotation, copy with a simulated clipboard, dismissal, Escape, focus return and secret clearing on close. Reviewed desktop and mobile layouts. |
| Exports | Empty selections explained the issue and queued nothing. Downloaded all three spreadsheets through the export worker and checked columns, rows and service filtering. |

## Deployment and recovery

- **Docker Desktop** ran an isolated main deployment with 22 services including two one-shot tasks. Tested loopback HTTPS with nginx 1.31.11-alpine and separate PostgreSQL 16.15-alpine databases. The portal health endpoint returned 200. The protected registry endpoint challenged anonymous requests with 401. The backup worker completed a restore check.
- **Intelligence** installed the signed December 21 package in 62 minutes 50 seconds. The importer read 8,897,417,192 bytes, completed the catalogs and exited successfully. Independent PostgreSQL counts matched the package and the authenticated portal after restart. The second startup recognized the snapshot as unchanged. All 20 services stayed up with zero restarts and both one-shot tasks exited successfully.
- **Ubuntu 24.04.5** ran in a clean, isolated VM with Docker 29.9.3 and Compose 5.8.1. Started all 20 long-running services with AppArmor enforced, no new privileges and seccomp filtering. The discovery, scan, patch and remediation worker probes passed. Health checks passed without kernel denials. The duplicate importer was disabled here. The full import ran on Docker Desktop. Later application fixes were exercised in the Linux test containers and on Docker Desktop.
- **Archive storage** tested filesystem protections, interrupted writes, tamper checks, deletion, restore and an HTTPS MinIO server using boto3 1.42.61. Small and 10 MiB multipart objects passed versioned restore and deletion. Use versioning and a dedicated prefix. An ETag and version recheck protects against an endpoint ignoring a stale condition during verification. Test the actual site's storage and credentials before rollout. No external AWS account or NFS server was used.
- **Workers** exercised encrypted Kubernetes discovery input, a Compose scan with heartbeat and returned artifacts, patch report verification including tamper rejection, remediation, polling, syslog redaction and deduplication, security feed updates, risk, retained SBOM settings, export and provisioning queue, cancel and purge. Provisioning used test credentials and simulated infrastructure. It did not create a cloud VM.
- **Scanner and patcher** scanned an nginx Alpine image through all seven stages, including Syft, Grype, Trivy and Dockle. Checked a no-applicable-fix Alpine image through download and Docker load. In a second offline upload, Copa and BuildKit upgraded eight Alpine 3.20 packages from a local HTTP mirror containing signed packages. Grype's fixable matches dropped from 71 to zero. Verified before and after reports, SHA-256, original repositories, absence of temporary patch files and successful default startup after reloading the download. A stale maintenance shell previously broke startup.
- **Signing and registry** exercised continuous approval denial and recovery and a signed two-architecture image plus Helm chart with Cosign. Tested an independent reader after the publisher stopped, bad key, missing child and revocation. Validated the replica proxy with HTTPS upstream, PostgreSQL and internal denial auditing.

## Intelligence import and retry

Package sequence `1797865621354`, built December 21, 2026 at 15:22:52 UTC, contains 13 sources. The portal reported the KEV, EPSS, Ubuntu VEX, Red Hat VEX and SUSE VEX feeds as loaded with December 21 acquisition dates.

| Data | Verified result |
| --- | ---: |
| VEX documents | 136,530 |
| VEX statements | 32,814,935 |
| Ubuntu statements | 25,636,803 |
| Red Hat statements | 6,794,227 |
| SUSE statements | 383,905 |
| Supplemental records | 746,932 |
| CISA KEV records | 1,861 |
| FIRST EPSS records | 431,519 |

Queries counted the document and statement tables and supplemental records by kind. Individual vendor and feed counts come from the installed package metadata. The supplemental total also includes additional enrichment, vulnerability and advisory sources.

A retry after an interrupted import exposed a PostgreSQL plan based on an empty table. The first count was still running after 71 minutes. The importer now refreshes statistics inside the transaction, before summarizing the newly inserted rows and temporary document list. All three counts finished in 78 seconds in the corrected run. A separate signed-package regression rolls back a first attempt and verifies both estimates before the retry counts statements.

The corrected full import ran in a separate, clean PostgreSQL volume. After verifying the committed data, I stopped the stalled test run and restarted the full stack with the validated volume and the original application and storage volumes. The recorded duration comes from one local installation. Hardware and feed size affect deployment time.

## Selected fixes found by validation

- Prevented cleanup racing a manual ingest, preserved restored ownership without restoring access tokens and hid unavailable result links. The worker retries failed initial previews before automatic deletion.
- Fixed machine account and theme interactions, deletion confirmation, retry feedback, validator sign-in and the handling of signed approval timestamps by independent readers.
- Fixed nested scan file ownership without increasing worker capabilities, scanner layer and output handling, patch mirror selection and TLS key readability checks in setup.
- Kept a VEX generation out of exclusion queries until the shared lock succeeds. Avoided repeated updates to the generation row inside one large import transaction and batched the inserts. PostgreSQL lock, generation and rollback checks passed. Corrected two test imports that registered the database listeners twice.
- Fixed a TLS syslog close that could discard the event on Windows. All 50 consecutive live deliveries matched. Both audit transports rejected untrusted certificates in 60 further attempts. The negative tests verify rejection at the peer that checks the certificate even when Windows reports a disconnect on the other end.
- Isolated export, setup and transfer test environment changes so that Windows keeps empty Git configuration values for subsequent shell-script checks.

## Automated checks

| Check | Outcome |
| --- | --- |
| Frontend | TypeScript and production build passed. 761 tests passed across 92 files. |
| Linux portal | 7,393 passed and zero failed across four groups and the restricted scan-worker suite. 173 cases skipped by default required dedicated environments. Ran the relevant PostgreSQL, Windows, Node, SQL parser, signing and registry checks separately. A real Docker 28.5.2 Fluentd test also captured stdout and stderr with Compose labels and timestamps. |
| Database and platform checks | PostgreSQL selections of 183, 43, 96 and 23 passed. Real Cosign and audit receiver suites passed 85 checks. Verified Windows sharing behavior and SQL parsing separately. The complete Windows portal suite finished with 7,396 passes, zero failures and 170 skips across four groups, including repeated groups after fixes. |
| Setup and packaging | 76 passed on Windows. The symlink case ran on Linux. Checked main and local Compose configurations with and without an archive mount. |
| Runtime, scanner and deployment | 164 Linux checks across supervision, scanning, collector, Trivy and chart suites. Helm-dependent coverage included the CI tool version and strict chart lint and packaging. |

The selections overlap. Do not add them together. Platform-specific, opt-in and integration cases are reported separately from the default suite. Test deployments used locally built application layers on a previously published CATS image, with a current signed intelligence payload. The report does not certify an unpublished registry digest.
