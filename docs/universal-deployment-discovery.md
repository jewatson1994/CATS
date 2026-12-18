# Universal deployment discovery

Discovery produces reviewable deployment evidence before Scan assesses its security. It does not deploy, build images, execute repository scripts, or authorize remediation. The existing direct-scan and Service Definition routes remain supported.

## Baseline and architecture audit

This implementation starts from `1946ce775c6eb19f9fe49860a27cac60a148cc25`, which includes the current accounts/access, Risk Profiles, VEX and ownership behavior. Work is isolated on `feature/universal-deployment-discovery`; main, OCI and Risk branches were not modified.

The earlier `service_definitions.py` adapter registry normalizes recognized values/catalog structures into components. It is not a general repository model: component/chart keys and service-specific confirmation precede acquisition. `definition_acquisition.py` preserves chart source files and recursive acquisition; `definition_routes.py` manages service-scoped preview and confirmation. Those workflows, OCI/chart acquisition and historical definition provenance remain intact. They are reused as compatibility inputs, not used as the universal inventory schema.

Existing safe archive staging in `compose_ingestion.py`, legacy definition detection, durable jobs/leases, owning-group authorization, the existing scan admission path and scanner result ingestion are reused. Helm rendering is retained through the native executable. Discovery uses a separate bounded renderer rather than exposing acquisition credentials or executing repository code.

New modules separate responsibilities:

- `discovery_routes.py`: group-scoped upload, progress, retry/cancel, review, confirmation, comparison and scan admission.
- `discovery_sources.py`: authenticated encrypted upload storage and bounded temporary decryption.
- `discovery_engine.py`: format detection, local resolution, native rendering coordination, canonical graph and diagnostics.
- `discovery_renderer.py`: restricted native command allowlist, Bubblewrap isolation and child syscall filter.
- `discovery_worker.py`: durable leasing, progress, cancellation checkpoints and immutable result persistence.
- `discovery_models.py`: additive inventory, confirmation and scan-association tables.
- `discovery_retention.py`: terminal-source expiry integrated with portal maintenance.

## Canonical inventory and versioning

Schema `1.0` contains `roots`, `nodes`, `edges`, `images`, `diagnostics`, `metrics`, `tool_versions`, `selection`, `archive_hash` and aggregate `completeness`.

| Entity | Fields and meaning |
| --- | --- |
| Root | Stable ID, relative path, detected technology, completeness. A candidate boundary, not an automatically created CATS service. |
| Node | Stable ID, root ID, kind, name, namespace, state, completeness, provenance. Represents resources, components and unresolved references. |
| Image | Reference, root ID, component ID, completeness and provenance. Preserves declared tags/digests without claiming a mutable tag was resolved to a digest. |
| Edge | Source ID, target ID and relationship kind: rendering, configuration, volumes/storage, selectors, dependencies, networks, sources or values. |
| Provenance | Source path/hash and, when rendered, rendered-content hash and tool identity. Raw configuration/Secret bodies are not inventory data. |
| Database version | Immutable inventory ID, job/group IDs, archive hash, content hash and timestamp. Confirmations retain selected roots, service, actor and partial acknowledgement separately. |

IDs derive from source-relative identities; content hashes permit version comparison. Rediscovery creates a new job/result. ORM guards and SQLite/PostgreSQL triggers reject inventory updates/deletes. A confirmation never overwrites an existing service inventory or historical scan evidence. One discovery can expose multiple candidate deployments; the operator selects boundaries for an existing service with exactly one owning group.

`complete`, `partial`, `blocked` and `invalid` describe interpretation coverage, not security compliance. Nodes distinguish declared, selected, rendered and unresolved evidence. No runtime-observed claim is generated. Component/image completeness conservatively inherits unresolved root diagnostics. Unknown controller semantics, missing references and unavailable renderers are reported rather than interpreted as complete coverage.

## Adapters and supported semantics

`DiscoveryAdapter` defines technology, filenames/detector, native tool/prefix and an optional trusted handler. `register_adapter` accepts installed server code only; uploads cannot install plugins. Handlers return bounded canonical fragments. Built-in adapters share local dependency indexing, graph extraction and diagnostics.

| Input | Implemented behavior | Limits |
| --- | --- | --- |
| Repository ZIP/TAR, chart TGZ, directories | Safe staging, mixed-format detection, source hashes, multiple candidate roots, LFS/submodule diagnostics | A GitLab project export containing only a Git bundle requires a separate source archive. |
| GitLab project URL | The portal retrieves the selected commit's repository archive and sends it through the same Discovery workflow. [GitLab import and deployment settings](discovery-workflow.md#import-a-gitlab-repository) | The administrator must approve the HTTPS instance or project. Private projects require a per-submission token. |
| Helm | Native root/umbrella/vendored chart rendering, default values, ordered override files, native helper/conditional/hook semantics, generated-resource inspection | Rendering requires chart contents from the uploaded source, an approved mirror or explicitly enabled Helm retrieval. |
| Flux HelmRelease | Parent-generated resources, local chart mapping, ordered ConfigMap valuesFrom, inline values, supported targetPath, release/namespace, dependencies; child rendering and declarative Kustomize postrendering | Secret values are unresolved. targetPath uses native Helm --set semantics; only inline patch/image postrenderers are supported. Source declarations do not imply artifacts are fetched. |
| Other Flux resources | Source and dependency evidence with explicit unresolved/controller diagnostics | Local/mirrored Git and OCI sources and local Flux Kustomization builds are supported. Bucket and full controller reconciliation remain unavailable. |
| Kustomize | Native build for local bases/overlays/components/patches/images/generators | Remote bases and executable plugins/extensions unavailable. Raw pre-transform images are not passed off as final output. |
| Docker Compose | Native config with ordered files, profiles, interpolation/env_file; images, dependencies, networks, volumes, build contexts | No builds. Build-only outputs remain unresolved. Restricted fallback parsing is explicitly partial. |
| Kubernetes | Standard Pod, Deployment, StatefulSet, DaemonSet, Job, CronJob containers/init/ephemeral containers; configuration/storage/selectors | Custom controller behavior requires a reviewed adapter. NetworkPolicy and live reachability are not evaluated. |
| Image references | Declared OCI/container image references | No registry digest lookup. |
| Service definition catalogs | Discovery follows recognized Helm and OCI entries in values files, resolves child charts, follows nested catalogs and records rendered workloads and images. [Catalog workflow](discovery-workflow.md#helm-charts-declared-in-valuesyaml) | Missing artifacts and values produce child diagnostics. Disconnected workers need uploaded charts or a configured local mirror. |

Resolution never silently accesses public networks. Local files must be inside the submitted source or an administrator-configured, integrity-verified mirror snapshot. Missing dependencies, unavailable Secrets and unsupported semantics remain visible. The inventory retains non-secret component override text for continued tuning; known Secret-derived values are redacted. Operators must still submit sanitized deployment configuration: source metadata and image names are evidence and cannot be reliably classified as secret automatically.

When creating a Discovery source, **Custom Helm assessment values** accepts private YAML and up to eight ordered files (128 KiB combined). API clients send multipart fields `assessment_values_files` and `assessment_values`. Every Helm chart in that source receives the files in order, followed by the pasted YAML, after its source and component values. CATS encrypts these inputs alongside the source. Refinements reuse them until the source is forgotten or expires. These passes bypass the retained render cache.

For a private Helm render, Discovery publishes the verified workload image references, their owning chart and its assessment status. An override can change the repository, the tag or both. Resource names, namespaces and rendered document digests stay private because a chart can derive them from the supplied values. When the output generates another controller or a post-renderer introduces an image the assessment cannot verify, the chart records partial coverage. A private override that changes service catalog selection also records partial coverage. Supply the public chart coordinates through an approved source to assess those charts independently.

## Worker and source security

The portal streams an upload into AES-GCM encrypted storage using a domain-separated key derived from `CATS_CONFIG_ENCRYPTION_KEY`; source identity is authenticated and plaintext SHA-256 is verified after decryption. There is no plaintext fallback. Retain the encryption key; changing it makes retained retry sources unreadable. Sources expire after terminal jobs by default at 24 hours (`CATS_DISCOVERY_SOURCE_RETENTION_HOURS`, clamped 1–168). Active sibling jobs prevent deletion. Manual source removal preserves inventory evidence but prevents retry. Portal multipart scratch and worker plaintext staging use bounded tmpfs in Compose; encrypted sources use the shared upload volume.

The dedicated worker runs UID/GID 10003, read-only root, no capabilities, no-new-privileges, CPU/memory/PID limits, a private temporary filesystem and a read-only upload mount. It has database access to lease/persist jobs; the renderer does not. Bubblewrap clears environment and exposes only the selected static tool, read-only job source, private tmp/proc/dev, and separate network/PID/user/mount namespaces. Child BPF blocks further namespace/mount operations and validates syscall architecture. No Docker socket, application directory, database credentials or other uploads enter the renderer. Shell commands, Helm executable postrenderers, Kustomize plugins and arbitrary executables are rejected.

Native invocation limits: 60 seconds and 16 MiB combined output. Repository archive limits: 10,000 entries (including directories), 128 MiB expanded total and 4 MiB per file. The HTTP upload limit remains 32 MiB by default (`CATS_DISCOVERY_MAX_UPLOAD_BYTES`, capped at 128 MiB). Direct Compose uploads retain their 500-entry / 32 MiB limits. Discovery reports the specific extraction rejection without exposing file contents. Archive safety; traversal, links, duplicates, malformed archives and excessive YAML structure are rejected. YAML is capped at depth 50 and 30,000 structural nodes. Downstream resource processing is bounded at 2,000 queue entries. These conservative limits intentionally reject some large projects; they are not a claim of support for unlimited repositories.

**Container sandbox policy:** Discovery, Scan, Patch and Remediation share `deploy/discovery-seccomp.json` for offline action setup and apply a stricter child filter after setup. AppArmor hosts also require the named worker profile and Compose overlay described in [worker isolation deployment](../deploy/worker-isolation.md). All four action workers probe the action runtime in their healthcheck. Hosts must support nested unprivileged user namespaces; no privileged mode, unconfined policy or added host SYS_ADMIN capability is required.

## Workflow, RBAC and Scan

See [operator walkthrough](discovery-workflow.md). Discovery is a dedicated navigation item, independent of Scan. Upload/reference input supports owning-group selection and environment/ordered-file options. Progress shows available stage/count metrics. Review includes roots, images, source evidence, graph JSON and diagnostics. Retry/rediscovery preserve earlier results; comparison lists stable IDs added, removed or changed.

After acquisition, the resource tuning workspace keeps the source and configuration in the current review. **Needs attention** lists unresolved resources with their cause; **All** and **Ready** include successful and configuration-only resources. Search matches names, paths and issues. Repeated diagnostics appear once with an occurrence count and expandable evidence. Lists show 25 resources per page, and each row opens its own correction controls. Full diagnostics and the complete inventory remain available below the workspace.

For a configurable Helm component, choose and reorder values files, then edit its non-secret YAML mapping. Existing chart defaults and source values apply first, selected files follow in order, and the component YAML applies after those files. Private assessment values, when supplied for the source, apply last. `component_values` and `component_overrides` are keyed by stable component ID; an empty list or empty YAML string clears that component’s selection or override. Shared values remain available separately. YAML overrides require a non-secret acknowledgement, are validated by the server, and must use references in place of secret contents. Supply missing charts or source files through **Supply missing files**, then **Render updated configuration**. Retry merges configuration changes into the existing settings, reuses the acquired source (including the pinned GitLab commit), and records a separate immutable pass. Previous results remain visible while rendering and after a failed pass; reopening a pass restores its saved settings and previous usable inventory. Confirmation requires the current completed inventory.

Group-level `service.edit` or `config.manage` authorizes Discovery management. Service-scoped grants do not imply group-wide access. Confirmation and scanning additionally require `scan.ingest` for the selected service and revalidate its single owning group. Confirmation can stage a new service with exactly the discovery owning group, using the existing Accounts staging authority plus group scan permission. Service management alone cannot stage services. CSRF and object-scope checks apply to mutations. Partial confirmation needs explicit acknowledgement; blocked/invalid inventories cannot be confirmed.

`Confirmed Discovery → Scan` calls `main._prepare_public_scan` and the existing durable scanner infrastructure. The scan carries the exact inventory/confirmation IDs, source/content hashes, selected roots, completeness and image provenance. Repeated requests reuse the recorded scan association. Existing scan limits still apply (including the configured maximum image count); Discovery does not silently truncate the inventory. Retries recover a previously admitted scan by its confirmation ID if the portal stopped before recording the association. Mutable tags remain mutable and are not used as immutable reuse evidence.

Existing SBOM, VEX, risk/classification, patch, remediation, validation and publication behavior is unchanged. Discovery's image-only handoff does not itself supply retained chart packages for existing Helm runtime validation. Inventory evidence can be referenced, but Discovery does not claim deployment validation or a second scanning/remediation implementation.

## Offline build and operation

Build the unified CATS image with `cats-image/Dockerfile.all-in-one` and set `CATS_IMAGE` to its tag. Discovery uses this same image. Deploy the updated Compose definition: its explicit entrypoint launches `app.discovery_worker` rather than the default portal entrypoint. Compose retains UID 10003, read-only storage, capability restrictions, resource limits and the approved seccomp profile. The shared image includes Helm, kubectl, Compose 2.39.4 and Bubblewrap; no runtime package download is required. Transfer the image and sandbox files into disconnected environments. `Dockerfile.discovery` is retained only as a compatibility wrapper.

Configure the source encryption key and supply local charts/configuration in the uploaded bundle. Native rendering additionally requires the approved container sandbox policy described above. Worker source mounts are read-only; portal writes and retention own the encrypted source volume. Durable leasing/recovery/cancellation reuse CATS infrastructure. One worker processes bounded work; scale only within database and storage capacity.

The main and local Compose templates enable render reuse by default and mount the dedicated `discovery_render_cache` volume at `/data/discovery-render-cache`. The release image creates this mount point for UID/GID 10003 with mode 0700, so a new named volume is writable by the restricted worker. Rebuild the image along with the updated Compose configuration. Set `CATS_DISCOVERY_RENDER_CACHE=false` to require fresh native output on every pass, including charts whose timestamps or random values must change. A custom bind mount must provide the same worker ownership and permissions; the worker does not elevate its privileges to repair it. The portal shares the cache directory for manual source removal and scheduled retention cleanup. Native renderers cannot access it.

## Verification and performance

Recorded on 2026-10-20:

- Docker worker image build succeeded. Native Helm 4.2.3, Kustomize 5.8.1 and Compose 2.39.4 fixtures passed under an ephemeral reviewed test policy with no network, non-root, cap-drop, read-only root and child BPF.
- Synthetic parent Helm → generated Flux HelmRelease/ConfigMap → valuesFrom → local child → declarative Kustomize postrenderer produced the expected final image, complete. Read-only source write failed; private temporary output succeeded.
- Discovery backend regression suite: 68 passed, including engine, renderer, routes/storage, PostgreSQL and real scan admission. After adding the Discovery-specific scan completion guard, the real handoff and legacy definition route suites passed all 8 tests (including the new completion regression).
- PostgreSQL tested real encrypted-source discovery, durable claim/finish, persistence and immutable-row rejection; existing lease recovery test passed.
- Real confirmation-to-durable-scan admission tested retained input archive, ownership, provenance and repeated-request association. This is queue admission, not an end-to-end vulnerability scan of registry images.
- Existing scanner/offline/release checks: 146 passed, 1 skipped. Legacy ingestion/definition checks: 133 passed, 1 failure. That 403-versus-404 no-access expectation was reproduced on unchanged baseline; it is not introduced by Discovery.
- Frontend Discovery tests, TypeScript, changed-file lint and production build passed. Full frontend lint has pre-existing unused variables in remediations.
- Synthetic 400 files / 1,200 Pods / 1,200 distinct images: 3.067 seconds wall, 2.984 seconds CPU, 4,429,131 bytes peak Python allocations with tracemalloc, 154,180 source bytes. Two simultaneous parser invocations finished in 2.035 seconds without tracemalloc. These are Windows parser measurements, not worker RSS, native render performance or database query benchmarks.

## Remaining acceptance work

The operator confirmed that actual Singularity repository/chart artifacts are available only in their isolated environment and cannot be accessed here. Its prior all-but-two-chart result has **not** been reproduced; the two unresolved charts cannot be investigated from synthetic fixtures. No real-world Singularity acceptance is claimed.

Full Flux controller semantics, incremental dependency-only rerendering, direct imports from Git hosts other than GitLab, and comprehensive hundred-chart/concurrent durable-worker resource benchmarks remain open. Exact offline mirror snapshots and a verified Discovery companion release export are implemented. Environment labels and ordered file choices are explicit operator selections; automatic reliable environment inference is not claimed. Review can associate an existing service or stage a new singly owned service with the existing staging authority. No automatic scan mode is enabled. Unsupported or incomplete interpretation stays visible and cannot be advertised as complete security coverage.

## Follow-up implementation (2026-10-20)

An administrator may enable `deploy/compose.discovery-mirror.yaml` alongside the main Compose file and set `CATS_DISCOVERY_MIRROR_DIR` to an absolute, administrator-controlled directory. The directory is mounted read-only only in the worker. Renderers see only the verified artifact staged into their job source. The worker reads `/opt/discovery-mirror/manifest.json`; uploaded files cannot supply this configuration. Example:

```json
{"version":1,"artifacts":[{"kind":"helm","reference":"oci://registry.internal/charts/example","version":"1.2.3","path":"example-1.2.3.tgz","sha256":"REPLACE_WITH_64_HEX_SHA256"}]}
```

Entries match exact kind (`helm`, `git`, `oci`), reference and version. Flux HelmRepository references use repository URL plus `/` plus chart name; Git/OCI snapshots use their declared URL and explicit commit/tag/branch or digest/tag. Hashes are verified before extraction; symlinks, traversal and duplicate identities are rejected. There is no floating-version selection. Explicitly enabled Helm retrieval can resolve identities absent from the mirrors; see the network configuration below. Mirror provenance records artifact hash and identity hash without local paths or credentials.

The tuning workspace supports another pass with revised non-secret configuration. `source_map` maps `Kind/namespace/name` to a source directory within the upload. Flux Kustomizations use native Kustomize for that local source and support simple `${NAME}` postBuild substitution from inline values and ConfigMaps. Secret substitutions and unsupported expressions remain unresolved. Candidate environment paths are review hints, never automatic environment selection. Each pass constructs a new immutable inventory and can reuse unchanged successful native output as described below.

The unified build script builds one image for the portal and all workers. `--discovery-offline-output <directory>` exports its Docker archive, approved seccomp profile, optional mirror overlay, checksums and import instructions. This exports the same unified image, not a second worker image; it is not a complete installation bundle. A real local export of the acceptance image produced a 610,633,216-byte archive with 13 layers in 9.122 seconds; all manifest checksums and the non-root image configuration were verified. Import/redeployment was not tested.

`python scripts/benchmark-discovery-renderers.py` provides a synthetic native benchmark. In the hardened, network-disabled worker with 1 CPU/1 GiB/128 PIDs, 12 jobs each rendering 100 objects across Helm/Kustomize/Compose took 0.619 seconds serial and 0.762 seconds with concurrency four (0.256-second median job, 0.307-second maximum). These small fixtures exclude database, queue and upload costs and do not establish production throughput.

Follow-up verification: 105 Discovery backend checks passed across engine, mirror security, renderer, routes, PostgreSQL and Scan handoff (run in focused batches); 4 frontend tests, TypeScript, changed-file lint and production build passed. An additional 49 scanner/offline/release regression checks passed. Scan admission covers both existing services and newly staged singly owned services. Hardened native tests additionally verified Helm targetPath list indices/escaped dots and mirrored Flux Kustomization ConfigMap substitution with inline precedence. Main-plus-mirror Compose configuration validated. These checks do not constitute a real registry vulnerability scan or Singularity acceptance.

The updated worker image `cats-discovery:followup` also built successfully. Repeating the native benchmark inside that image with the same restrictions passed all three renderers: 0.556 seconds serial and 0.746 seconds at concurrency four. This validates the packaged renderer execution path, not production throughput.


### Follow-up: Flux sources, approved retrieval, and render reuse

Flux HelmRelease `chartRef` can resolve OCIRepository archives and HelmChart indirection. Kustomization namespace, name prefix/suffix, image transformations, and inline patches are applied through a native Kustomize overlay before supported post-build substitution. Unsupported controller options still report incomplete resolution. These additions have automated fixture coverage; they are not a claim of full Flux-controller parity or Singularity acceptance.

HTTPS dependency retrieval remains opt-in. Administrators configure `CATS_DISCOVERY_HTTPS_ARTIFACT_MANIFEST` with an absolute path outside the uploads directory. Its version-2 JSON has `allowed_origins` and `artifacts`; each artifact specifies `kind`, exact `reference`, exact `version`, HTTPS archive `url`, and `sha256`. The existing version-1 local mirror takes precedence for matching identities; a failed local artifact does not silently fall back to the network. `CATS_DISCOVERY_ARTIFACT_CA_FILE` optionally adds a trusted CA bundle. URLs cannot contain credentials, queries, or fragments. Redirects and environment proxies are disabled. Certificate and hostname verification remain required. Downloads have compressed-size, socket-timeout, elapsed-budget, checksum, and subsequent extraction checks. The administrator must configure worker egress/DNS restrictions for approved enterprise mirrors; renderer networking remains disabled. This retrieves approved archives, not arbitrary Git clones or authenticated registry sessions.

`CATS_DISCOVERY_RENDER_CACHE` defaults to `true`. Successful native output is encrypted with the configured source-storage key and reused only when the source/group identity, output limit, native tool version, arguments and hashes of every renderer-visible file match. Failed renders are not cached; a successful command whose output cannot be parsed as evidence is invalidated. Corruption causes a fresh render, and unknown tool versions disable reuse. Hit/miss counts are recorded in inventory metrics. The cache is capped at 64 MiB with oldest-file eviction and has no separate expiry timer. Forgetting or expiring a source removes its cache entries and pending encrypted writes without removing other sources’ entries or inventory history. A cache cleanup failure prevents source removal from reporting success. The configured `CATS_DISCOVERY_RENDER_CACHE_DIR` volume persists across worker recreation. Outside these Compose templates, use the same directory for the portal, maintenance and discovery workers; the fallback is a directory in temporary storage.

Reuse preserves prior output from potentially nondeterministic templates; set `CATS_DISCOVERY_RENDER_CACHE=false` when fresh output is required. Each retry still revalidates/resolves sources and constructs a separate immutable inventory. Supported dependency snapshots reduce native rendering work; unknown dependency semantics use conservative whole-source invalidation. No historical inventory is overwritten.

Follow-up verification: 123 combined engine, artifact-retrieval, cache, renderer, route, Scan handoff, and release-packaging tests passed. The Discovery image rebuilt successfully, and native Kustomize transformations plus encrypted render reuse passed inside the non-root, network-disabled, read-only renderer container. HTTPS tests exercise transport configuration and bounded mocked responses; deployment-specific live mirror authentication/TLS and real Flux controller parity still need environment testing. Singularity artifacts remain unavailable.


### Dependency-scoped render snapshots

With render reuse enabled, supported Helm invocations now copy only the selected chart (including vendored dependencies) and ordered values files into a private temporary snapshot. The native renderer sees that snapshot, and its entire contents are hashed. Generated values filenames are normalized, so identical effective values can reuse a downstream render across retries despite new temporary filenames. Changing a chart file, vendored dependency, selected values, release name, namespace, or set argument invalidates that render. Unrelated repository files do not.

Supported local Kustomize dependency closures are similarly snapshotted while preserving relative references. Unknown invocation flags or dependency semantics retain conservative full-source rendering and hashing. Compose remains conservative. Snapshotting never fetches dependencies or executes repository code. Cache use is enabled by default and can be disabled when fresh nondeterministic output is required. This reduces native rendering work; source parsing, dependency resolution, and review inventory construction still run on each retry. Metrics include `dependency_scoped_renders` alongside cache hits and misses.

### Flux values and verification follow-up

HelmRelease inline chart specifications and referenced HelmChart objects now support ordered `valuesFiles` and `ignoreMissingValuesFiles`. Selected files replace the chart defaults; later files override earlier ones, and release values retain their later precedence. Git/OCI source files resolve relative to the source snapshot. Chart-local files resolve relative to the chart. Rendering uses a private chart copy, preserving the original source.

Missing optional ConfigMap/Secret references no longer falsely make discovery incomplete. Present Secret values remain blocked, as do malformed references and missing keys in existing objects; optional does not suppress those errors.

Verification: 156 focused tests passed across the engine, extraction, retrieval, render cache/input closure, sandbox, routes, Scan handoff and release packaging. The Discovery worker image built successfully. Real Helm and Kustomize checks passed in the non-root, read-only, network-disabled worker with the approved seccomp profile: unrelated-file cache reuse, chart-change invalidation, shared Kustomize bases, and Flux ordered values with inline overrides.

This is dependency-specific native render reuse, not a persistent incremental graph scheduler. Source parsing and dependency resolution still rerun. Unknown Kustomize constructs and Compose retain conservative whole-input invalidation. Operators can disable reuse for nondeterministic templates. Unsupported controller behavior remains explicitly incomplete. Singularity acceptance remains unverified because its artifacts are unavailable.

### Supplemental dependencies and local acceptance (2026-10-20)

A completed discovery now offers **Supply missing files**. Upload a non-secret values file, chart archive, or dependency bundle, select its relative destination directory, and submit it with the resolution settings. The group-scoped, CSRF-protected endpoint creates a new durable job; it does not modify the earlier inventory. Uploads are encrypted, limited to eight supplemental steps, and extracted with the existing traversal, symlink, expansion and file-count protections. Overlays are add-only: existing paths and case-insensitive collisions are rejected. To replace an existing input, upload a new source bundle. Plaintext secrets must not be supplied; acknowledgement is an operator assertion, not automatic secret detection.

Each supplemental inventory records its parent job/inventory/content hash and source/file SHA256 provenance. Source expiry and removal also remove encrypted supplemental inputs and cached native output for the original source while retaining inventories. With render reuse enabled (the default), unchanged dependency-scoped Helm/Kustomize snapshots can reuse native output; Compose conservatively hashes all visible input. Parsing and inventory assembly still rerun. The dedicated render cache volume survives worker recreation; temporary artifact-download caches remain separate. This is selective native rendering, not a persistent minimal-subgraph scheduler.

Approved HTTPS artifacts also have bounded encrypted scratch reuse when caching is enabled. Every resolution checks the current administrator manifest before reuse and validates the cached content digest. Removed authorization cannot be bypassed by a cache hit; corrupt bytes are retrieved and verified again. This does not add arbitrary Git cloning or registry authentication.

Native Compose configuration now owns include/extends, interpolation and selected profile resolution. A successful native result clears obsolete fallback-parser limitations. Security-related interpolation restrictions remain enforced. Only the preferred default override is selected automatically; explicit ordered files remain available. Native custom tags in canonical Compose filenames work; custom tags in noncanonical included files can still cause conservative incomplete diagnostics.

See [local acceptance report](discovery-local-acceptance-2026-10-20.md) for exact verification and disconnected-environment limitations.


### Repository archive worker verification (2026-10-20)

The local `gitlab-master.zip` (SHA-256 `876e6c807959b7d5b585459ca10f172196798a5f53e8a20b79ed11dcee49dbc4`) was submitted as encrypted input to an actual isolated Discovery worker backed by PostgreSQL. It processed 1,220 files and identified nine candidate roots, including the GitLab root Helm chart. This is archive ingestion acceptance, **not successful GitLab image inventory acceptance**: zero images were rendered.

Native Helm independently confirmed nine absent chart dependencies. Worker preflight now reports each missing dependency instead of a generic render error:

| Chart | Required version |
| --- | --- |
| cert-manager | v1.21.2 |
| prometheus | 29.31.1 |
| gitlab-runner | 0.94.0 |
| gitlab-zoekt | 4.1.0 |
| openbao | 0.20.0 |
| traefik | 10.19.4 |
| kubernetes-ingress | 1.39.4 |
| gateway-helm | 1.9.2 |
| ai-gateway | 0.15.3 |

Supply these charts under the parent chart's `charts/` directory, or configure the existing administrator artifact manifest with exact `helm`, repository URL plus chart name, and requested version identities. Root and Flux chart rendering now resolve missing unpacked chart dependencies through that resolver, bounded by depth and repository resource budgets. There is no implicit public retrieval. Helm still validates packaged dependencies and version constraints; generic renderer failures remain sanitized because native stderr can contain secrets. Successful dependency acquisition does not guarantee the GitLab chart has all required deployment values; that remains to be tested after the chart packages are available.

Reproduce with `scripts/test-discovery-deployed.ps1 -Image <updated-discovery-image> -Archive <path-to-gitlab-master.zip>`. The archive mode records the resulting inventory and checks that roots were found; it does not assert complete rendering. Without `-Archive`, the separate synthetic acceptance workflow verified native Helm v4.2.3, Kustomize v5.8.1, Compose 2.39.4, supplemental partial-to-complete rerendering, historical evidence preservation, PostgreSQL persistence, confirmation, idempotent Scan handoff, and five image references. Synthetic success is not GitLab or Singularity acceptance.

### Helm network retrieval and live archive acceptance (2026-10-21)

Discovery now honors `HELM_ALLOW_NETWORK=true` in the worker. Both Compose definitions forward the setting; it defaults to false. The worker reads current global `oci_registries` and `trusted_ca_certificates` portal settings when each job executes. Configured registry namespaces authorize OCI chart sources, and saved encrypted credentials are decrypted only for scoped registry authentication. TLS uses system roots plus portal-managed CAs and, optionally, `CATS_DISCOVERY_ARTIFACT_CA_FILE`. Certificate and hostname verification remain enabled.

Additional administrator settings are JSON arrays:

- `CATS_DISCOVERY_HELM_SOURCES`: permitted HTTPS Helm repository or OCI namespace prefixes. `["*"]` permits all valid HTTPS Helm and OCI chart sources when `HELM_ALLOW_NETWORK=true`.
- `CATS_DISCOVERY_HELM_TOKEN_ORIGINS`: explicitly approved OCI bearer-token service origins.
- `CATS_DISCOVERY_HELM_ORIGINS`: explicitly approved chart download/CDN redirect origins.

With individual source entries, a public repository may require both its repository source and a separate CDN origin. A configured registry does not automatically authorize arbitrary token servers or redirects. To allow all chart sources for Discovery, set `HELM_ALLOW_NETWORK=true` and `CATS_DISCOVERY_HELM_SOURCES=["*"]`. The wildcard also permits valid HTTPS chart download/CDN origins and public anonymous OCI bearer-token services without separate origin entries. Private registry credentials remain namespace-scoped: sending them to a separate token service still requires its explicit origin in `CATS_DISCOVERY_HELM_TOKEN_ORIGINS`. An unlisted token service may be requested anonymously. This setting controls Discovery retrieval and does not grant Cyber approval or authorize publication. Defaults remain unchanged.

Cross-origin redirects strip authorization. Uploads cannot authorize sources or change these settings. TLS certificate and hostname verification, exact chart versions and checksum requirements apply in both source-policy modes. Exact local/HTTPS manifest entries take precedence; integrity failures do not trigger a network fallback. HTTPS chart indexes must supply SHA-256 checksums; OCI layers are verified against their manifest digests. Retrieval has byte, timeout and redirect bounds. Extracted charts retain traversal, link, duplicate-path, expansion and recursion checks. Renderers remain network-isolated with no registry or database credentials.

Rebuild/recreate the Discovery worker to deploy these code and Compose changes. After changing only the environment settings on an updated deployment, recreate the worker with `docker compose --project-directory . --env-file .env -f templates/compose.local.yaml up -d --no-deps --force-recreate discovery-worker` (or `docker compose --env-file /secure/cats.env -f templates/compose.main.yaml up -d --no-deps --force-recreate discovery-worker` for the main template), then retry Discovery. `HELM_ALLOW_NETWORK` enables the controlled retriever, not unrestricted Helm subprocess networking. Private authenticated HTTPS chart repositories are not implemented by this OCI credential integration; use a configured artifact mirror where needed.

The public `gitlab-master.zip` identified above passed an actual durable-worker/PostgreSQL/native Helm run with 1,220 source files, nine candidate roots, 283 nodes and **45 image occurrences / 22 distinct image references**. All nine external chart dependencies resolved: seven through approved network retrieval and two through explicit local mirrors. Traefik's configured endpoint returned HTTP 403, so its exact 10.19.4 chart was obtained from the official alternate repository and checked against its published checksum. The AI Gateway index omitted a checksum, so the exact 0.15.3 artifact was explicitly pinned locally after HTTPS retrieval; that pin is not a publisher-provided checksum. Production checksum enforcement was retained.

The archive's default values do not render: this GitLab chart requires external database, Redis, object storage and issuer settings. The successful test explicitly selected these existing repository examples, in order:

1. `gitlab-master/examples/values-certificates.yaml`
2. `gitlab-master/examples/values-external-database.yaml`
3. `gitlab-master/examples/redis/sentinels.yaml`
4. `gitlab-master/examples/values-external-objectstorage.yaml`

These are example configurations, not evidence of an actual deployed GitLab environment. No database, Redis, storage or Secret was created or contacted to render them. The inventory correctly remains partial: unresolved Secret/resource references, custom resources, ambiguous example identities, and unsupported CI/schema documents remain reported. This is successful native image discovery, not full deployment or Singularity acceptance.

Reproduce using `scripts/test-discovery-deployed.ps1` with `-Archive`, `-AllowHelmNetwork`, JSON `-HelmSources`, `-HelmOrigins`, `-HelmTokenOrigins`, the checksum-pinned `-ArtifactMirror`, and `-DiscoveryOptions` containing the ordered `values_files` above. Network-enabled archive acceptance asserts a nonempty rendered image inventory. The local run log is `.test-temp/gitlab-network-worker7.log`; its inventory records resolved artifact hashes and selected values.

Verification: 122 focused tests passed, including real local TLS with custom CAs, untrusted/hostname-mismatch rejection, credential scopes, token/redirect restrictions and archive protections. The updated image also passed the separate deployed synthetic workflow: Helm 4.2.3, Kustomize 5.8.1, Compose 2.39.4, five images, supplemental rerendering, immutable PostgreSQL evidence, confirmation and idempotent Scan handoff. The public archive test did not run a vulnerability scan. Private registry credentials and the disconnected environment still require deployment testing.


### Normal deployment: public GitLab archive profile

The normal Compose worker now mounts `CATS_DISCOVERY_MIRROR_DIR` read-only at
`/opt/discovery-mirror`. The default `deploy/discovery-mirror/manifest.json` is
empty. Include this directory when transferring deployment files.
Network access requires `HELM_ALLOW_NETWORK=true` and an administrator source
policy: individual source, token and redirect entries, or
`CATS_DISCOVERY_HELM_SOURCES=["*"]` for all valid sources and anonymous token services.
Separate token services still need explicit `CATS_DISCOVERY_HELM_TOKEN_ORIGINS`
entries to receive private registry credentials. Existing portal registry credentials
and managed CA trust are used by the worker; renderers remain isolated from credentials.

For the public GitLab chart example, review `deploy/discovery-gitlab-public.json`,
then run `python scripts/configure-discovery-gitlab.py --apply`. This updates the
normal `.env`, preserves unrelated settings, and installs two checksum-pinned
chart mirrors under `deploy/discovery-mirror-local`. Use `--artifact-cache PATH`
with previously downloaded chart files when preparing offline. Other remote
charts still require approved reachable sources or additional internal mirrors.
Recreate with `docker compose --project-directory . --env-file .env -f templates/compose.local.yaml up -d --no-deps discovery-worker`; no test override
is required. Transfer the configured mirror directory and approved settings to
another deployment explicitly; local `.env` is not committed or replaced by builds.

Select the four `discovery_options.values_files` from the profile in Discovery's
configuration context, in the recorded order. These are example external database,
storage, Redis, and certificate settings, not inferred production configuration.
For real deployments supply their actual non-secret values instead.

Normal `cats` deployment verification (2026-10-21): job
`563694c9b7be44fbbdb77fc3b2a0cd7f`, inventory
`1bef8176a5d9411aa1855a174a1fb371`, processed the existing `gitlab-master.zip`
through PostgreSQL and the deployed native-rendering Discovery worker using only
normal Compose/.env settings. It produced 45 image references, with no unavailable
Helm dependencies or native rendering failures. Inventory remains partial:
72 Secret-reference diagnostics, 26 custom-resource diagnostics, 6 unresolved
resource references, 3 ambiguous identities, and 5 unsupported documents.
No scan was submitted and the previous inventory was preserved.

### Authenticated upload and values-selection acceptance (2026-10-21)

Tested the normal browser upload workflow at `http://localhost:8080` with
`gitlab-master.zip` (SHA256
`876e6c807959b7d5b585459ca10f172196798a5f53e8a20b79ed11dcee49dbc4`),
PostgreSQL, and the deployed native-rendering Discovery worker.

- Initial UI upload `accb197cb98f467081f64004e277d769` produced zero images
  and correctly displayed **Needs attention**, rather than a green completion bar.
- Selected the four example values files listed above through the UI, in order,
  and clicked **Render with selected values**. New immutable run
  `6d47d0e6c4db4eca849ab8057ca84b96` produced **45 image references and 283
  components across 9 deployment roots**. Reopening the original run confirmed
  its inventory was preserved.
- No-values rerun `dbef56668ab5482abdbed98845058cb5` verified the UI identifies
  GitLab's missing `certmanager-issuer.email` setting. Chart validation can report
  required settings one at a time; rerender after correcting each reported key.

Discovery lists candidate values files and lets operators add, remove, and order
them without editing JSON. Candidate files are not automatically approved for a
deployment. Diagnostics retain validated value paths, not raw renderer output or
secret values. Existing renderer isolation and retrieval safety controls remain.

Verification: 77 renderer/engine tests and 6 frontend tests passed; TypeScript and
release image builds passed. This is real browser-to-worker image discovery, not
a vulnerability scan or full deployment acceptance. The inventory remains partial
because external Secrets and other unresolved resources require operator review.
Example values are not production configuration. Singularity and the disconnected
deployment remain unverified. No push or merge was performed for this change.

### Shared-image worker acceptance

Discovery runs from the same `CATS_IMAGE` as the portal and other workers. Deploy the rebuilt image **and** the updated Compose definition: `entrypoint: []` is required to bypass the image's default portal entrypoint. The worker still runs as UID/GID 10003 with its existing read-only filesystem, dropped capabilities, seccomp policy and renderer sandbox.

Local verification of this change:

- Built `cats-image/Dockerfile.all-in-one` successfully, including the frontend production build.
- Four release-packaging tests passed; both deployment Compose files validated.
- Ran `scripts/test-discovery-deployed.ps1 -Image cats:discovery-shared-test` against real PostgreSQL and a separate restricted worker. Queued jobs were consumed, native Helm/Kustomize/Compose rendering produced five image references, and supplemental resolution preserved prior evidence.
- Inventory confirmation, durable Scan-job linkage and idempotent handoff passed. This verifies scan dispatch, not execution of a vulnerability scan or deployment into the operator's disconnected environment.
