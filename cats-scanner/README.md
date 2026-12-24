# CATScan

CATScan is the reusable tool image for the CATS scanning pipeline. It keeps
scanner installation out of application pipelines and provides a consistent,
reviewable toolchain:

- Syft for SBOM generation and Grype for offline vulnerability scanning
- Trivy for offline vulnerability, configuration and rendered Kubernetes manifest scanning
- Dockle for container-image hardening checks
- Helm, kubectl and Docker Compose for rendering
- kind for deployment validation and Copa for patch jobs
- Docker CLI, `jq`, `yq`, Bash, curl, BusyBox wget, git, Miller, zstd, and supporting tools

The image contains no service data or credentials.

## Integrity and version policy

The [Dockerfile](Dockerfile) pins the versions and SHA-256 checksums of the
amd64 release files. The build verifies downloaded and preloaded files before installation.
The [unified image](../cats-image/Dockerfile.all-in-one) also pins Cosign.

From the repository root, run `python scripts/update-image-tools.py --check`
to compare the current pins with upstream release metadata. Run
`python scripts/update-image-tools.py` to refresh versions and checksums together.
Use `--tool trivy` to limit a refresh to a single tool. The script checks the
exact release asset digest published on GitHub or the publisher's checksum file
for Helm, kubectl and Dockle. A changed checksum for an unchanged version
requires manual investigation.

Connected builds compile Dockle and kind from tagged sources using a digest-pinned Go
image. The [Dockle](dockle/go.mod) and [utility](utilities/go.mod) manifests and
their adjacent Go checksum files lock the upstream sources and dependencies.
The updater checks both modules and their manifests against the Go checksum
database. After a dependency change, verify the kind version and compare Dockle's
JSON output on the same offline image archive. The compiler and module cache
stay in the builder stage.

The standalone BuildKit worker uses [runc](runc/go.mod) built with seccomp
support. Renovate tracks its Go dependencies. The offline self-test verifies
that the installed runtime advertises the seccomp error action.

Two temporary changes to verified vendored sources keep the legacy Docker
engine module out of the linked tools. Dockle and deckoder use the maintained
`go.podman.io/image/v5` transport. Buildx uses BuildKit's ID generator to
produce default builder names like `builder-<id>`. Explicit names and collision
retries are unchanged. The upstream graphs still list the old module. Each
build checks both the expected source and the linked binary. Review and remove
each change when its upstream project migrates.

Automatic updates stay on the current major version. kubectl stays on its current
minor version to preserve compatibility with the bundled kind node. Use
`--tool <name> --allow-major` for a deliberate compatibility upgrade. Review
the release notes and test the rebuilt images before merging an update.

## Build and test locally

Run from the repository root. The build includes the same minimal offline action
modules as the unified image; see [worker isolation](../deploy/worker-isolation.md)
for required runtime policies and preflight.

```bash
docker compose -f cats-scanner/compose.yaml build
docker compose -f cats-scanner/compose.yaml run --rm catscan
```

The Compose command runs `catscan-self-test`, which verifies tool versions,
lints and renders the bundled smoke-test chart, scans the rendered manifest
using Trivy's embedded checks, and validates the JSON report shape.

To inspect versions only:

```bash
docker compose -f cats-scanner/compose.yaml run --rm catscan catscan-version
```

## Disconnected image builds

If the Docker builder cannot reach the publishers, download the pinned files
on an approved connected system and follow the
[offline archive naming instructions](tool-archives/README.md).

Local archives receive the same checksum checks. Supplying a Dockle or kind file
selects its upstream binary, including its original Go toolchain and dependency
versions. The build still needs the base and builder images, Alpine packages,
and Go modules for tools such as yq, Miller and Skopeo. For fully disconnected
operation, build on a connected system and transfer the complete scanner image.

## Built-in offline LoadBalancer bundle

The scanner image includes MetalLB `0.16.1` native Layer 2 controller and speaker
archives under `/opt/cats/validation/loadbalancer`. No operator manifest is
required for automatic generic LoadBalancer validation. The bundle is installed
only into the disposable validation cluster, not the deployment target.

`build-loadbalancer-bundle.py` pins the upstream manifest SHA-256 and both
linux/amd64 image manifest/config digests. It validates every uncompressed image
layer against the pinned config, sets `imagePullPolicy: Never`, and emits
`bundle.json` with runtime integrity hashes. The versioned tags are preserved
in Docker archives for kind's offline image import; a mutable registry tag is
never used to fetch an image. Skopeo is also included in the final image for
broker acquisition; offline scanning actions cannot execute it or reach registries.

For disconnected builds, supply these additional inputs in `tool-archives/`:

```text
metallb-native-v0.16.1.yaml
metallb-controller-v0.16.1-linux-amd64.tar
metallb-speaker-v0.16.1-linux-amd64.tar
```

The image archives must each contain the corresponding single versioned image
tag. The same config/layer verification applies to supplied archives. Alpine
base images and packages must also be cached or available from an approved
internal mirror. Connected builds download only during image construction.

To build just this bundle for validation acceptance testing:

```bash
docker build -f cats-scanner/Dockerfile --target validation-loadbalancer -t cats-validation-lb-bundle .
```

The [official MetalLB installation](https://metallb.io/installation/) publishes
the pinned native manifest. This design uses in-cluster components so their
lifetime is the disposable cluster's lifetime. The alternative
[Cloud Provider KIND](https://github.com/kubernetes-sigs/cloud-provider-kind)
runs outside the cluster with Docker access and, by default, monitors all KIND
clusters. That requires additional host-helper ownership and discovery controls
for concurrent isolated runs. MetalLB provides generic IP allocation and L2
advertisement, not AWS/Azure/GCP-specific annotations, public routing, or a
guarantee that a workstation can reach the allocated IP. Reachability is only
reported when independently probed.

## Offline Trivy behavior

Use the supplied wrapper for configuration and rendered-manifest scans:

```bash
catscan-trivy-config --format json --output trivy-config.json ./manifests
```

`catscan-trivy-config` disables checks updates, version checks, telemetry, and
progress output. Trivy embeds a release-time checks bundle, so
configuration scanning works with no external database or registry access.

The runtime cache path is:

```text
/opt/catscan/trivy-cache
```

The scanner reads this directory through `TRIVY_CACHE_DIR`. GitHub supplies
a unique `TRIVY_DB_REFRESH` build argument for each release attempt. The
pinned Trivy CLI downloads the schema 2 vulnerability database from
`ghcr.io/aquasecurity/trivy-db:2`, with `mirror.gcr.io/aquasec/trivy-db:2`
as a fallback. The build rejects a source whose `UpdatedAt` is over 48 hours
old or more than 10 minutes ahead of the build clock. A native scan checks
that the database returns findings with networking disabled.

For a disconnected local build, omit `TRIVY_DB_REFRESH` and follow the
[preloaded database instructions](trivy-cache/README.md). The image disables
automatic database and check updates. The portal uses a private writable cache
for each scan and publishes managed updates separately. Existing data volumes
retain their contents across upgrades.

To repeat the release freshness and offline checks with the scanner account,
run the following command. Omit `--fresh` to test an older offline snapshot.

```bash
docker run --rm --network none --read-only --user 10002:10002 \
  --tmpfs /tmp:rw,nosuid,nodev,mode=1777 \
  --entrypoint catscan-trivy-db catscan:local check --fresh
```

## Offline Helm and umbrella charts

Helm uses these in-image paths:

```text
HELM_CACHE_HOME=/opt/catscan/helm/cache
HELM_CONFIG_HOME=/opt/catscan/helm/config
HELM_DATA_HOME=/opt/catscan/helm/data
```

For reliable offline operation, vendor every dependency archive under the
umbrella chart's `charts/` directory and commit `Chart.lock`. Rendering the
umbrella chart then includes nested subcharts in one manifest stream:

```bash
helm lint charts/my-service
helm template my-service charts/my-service \
  --namespace my-service \
  --include-crds \
  --values charts/my-service/values.yaml \
  > rendered.yaml

catscan-trivy-config \
  --format json \
  --output trivy-helm.json \
  rendered.yaml
```

`helm dependency build --skip-refresh` prevents repository index refreshes,
but it can still need a dependency archive. Vendoring dependencies under
`charts/` is therefore the dependable air-gapped method. A service with several
subcharts should point the pipeline at its top-level umbrella chart; Helm will
render enabled nested dependencies using that chart's values.

## Grype database

The scanner image refreshes the Grype vulnerability database during the Docker
build and carries that cache into the final image. The default endpoint is
Anchore's v6 distribution URL. To use an approved internal mirror, override
the build argument:

```bash
docker build \
  --build-arg GRYPE_DB_REFRESH="$(date -u +%Y%m%d%H%M%S)" \
  --build-arg GRYPE_DB_UPDATE_URL=https://mirror.example/grype/v6/latest.json \
  -f Dockerfile .
```

Change `GRYPE_DB_REFRESH` for each rebuild (or use `--no-cache`) so Docker
does not reuse a previously downloaded database layer. The final all-in-one
image must always be built from the freshly rebuilt scanner base; it cannot
recover a database that is absent from an already-cached base image.

For a connected build from the repository root:

```bash
docker build --pull \
  --build-arg GRYPE_DB_REFRESH="$(date -u +%Y%m%d%H%M%S)" \
  -f cats-scanner/Dockerfile -t catscan-base:local .
```

The build fails unless it finds a non-empty `vulnerability.db`, validates its
Grype metadata, and successfully runs `grype db status` with automatic updates
disabled. A prepared cache directory or `grype-vuln-db.tar.zst` may be placed
in `grype-db/`; the Dockerfile uses/imports that content and performs the same
checks without needing network access.

The runtime image disables Grype's automatic network update and database-age
failure checks, so scans remain usable in an air-gapped environment. Rebuild
the image when a newer vulnerability snapshot is approved.

After building, verify the bundled database and an offline scan explicitly:

```bash
docker run --rm --network none cats-tool:local \
  sh -ec 'du -sh /opt/catscan/grype-db; GRYPE_DB_AUTO_UPDATE=false GRYPE_DB_REQUIRE_UPDATE_CHECK=false GRYPE_DB_VALIDATE_AGE=false GRYPE_CHECK_FOR_APP_UPDATE=false grype db status && grype dir:/usr --output json >/tmp/grype-offline.json'
```

The `--network none` test uses files already present in the image and will fail
if Grype tries to update or cannot read the bundled cache.

To explicitly prepare the build-context cache on a connected build host, run:

```bash
./cats-scanner/scripts/prepare-grype-db.sh
```

This updates `cats-scanner/grype-db/` using the installed Grype client, then
validates the database structure and status. The directory's `.gitkeep` is not
considered database content and cannot satisfy the image build validation.

For an explicitly approved offline archive, the existing import helper remains
available. Place the archive and metadata in `grype-db/` before building:

```text
grype-db/
  grype-vuln-db.tar.zst
  latest.json
  import.json
```

Import it in a scan job with:

```bash
catscan-import-grype-db
```

If no archive exists, the helper safely does nothing. Existing Syft, Grype, and
patching/Copa workflows are otherwise unchanged.

## Enterprise certificates

Place a PEM bundle containing the trusted roots and intermediate at:

```text
certs/host-ca-bundle.crt
```

Separate public `.crt` files are also supported. Never place private keys in
this project or image. Rebuild CATScan whenever the enterprise trust chain
changes.

## Publish from GitLab CI

The optional GitLab pipeline builds an immutable commit/tag image plus
`latest`. By default it publishes to the current GitLab project's container
registry:

```text
$CI_REGISTRY_IMAGE
```

The job accepts these neutral overrides:

- `CATSCAN_IMAGE` — complete destination repository
- `CATS_REGISTRY` — registry host; defaults to `CI_REGISTRY`
- `CATS_REGISTRY_USERNAME` — defaults to `CI_REGISTRY_USER`
- `CATS_REGISTRY_PASSWORD` — defaults to `CI_REGISTRY_PASSWORD`
- optional `CATSCAN_BASE_IMAGE` (defaults to `alpine:latest`; set this to an approved internal base when required)

Use a narrowly scoped robot or workload identity with pull/push access only to
the scanner image repository.

After building, CI runs `catscan-self-test` before either tag is pushed.

## Use from a scanning template

```yaml
default:
  image: "registry.example.invalid/security/cats-scanner:latest"
```

Because GitLab pulls the job image before `before_script`, configure registry
authentication on the runner or through `DOCKER_AUTH_CONFIG`. Scan jobs can
then verify the installed toolchain with:

```bash
catscan-version
catscan-self-test
```
