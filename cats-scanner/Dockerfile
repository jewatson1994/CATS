ARG BASE_IMAGE=alpine:3.24
ARG GRYPE_VERSION=0.124.0
ARG GRYPE_SHA256=eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe
ARG SYFT_VERSION=1.58.0
ARG SYFT_SHA256=8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8
ARG TRIVY_VERSION=0.77.0
ARG TRIVY_SHA256=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
ARG HELM_VERSION=4.3.3
ARG KUBECTL_VERSION=1.38.0
ARG COMPOSE_VERSION=5.8.1
ARG KIND_VERSION=0.33.0
ARG DOCKLE_VERSION=0.4.15

# The upstream release binary bundles an older Go toolchain. Build the same
# source with a locked module graph unless an offline archive was supplied.
FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS go-builder
WORKDIR /src
COPY cats-scanner/certs /usr/local/share/ca-certificates
RUN for cert in /usr/local/share/ca-certificates/*.crt; do \
      if [ -f "$cert" ]; then cat "$cert" >> /etc/ssl/certs/ca-certificates.crt; fi; \
    done
ENV CGO_ENABLED=0 GOMAXPROCS=4 GOTOOLCHAIN=local GOPROXY=https://proxy.golang.org

FROM go-builder AS dockle-builder
COPY cats-scanner/dockle/go.mod cats-scanner/dockle/go.sum cats-scanner/dockle/deps.go ./
ARG DOCKLE_VERSION
ARG DOCKLE_SHA256=8bfc9183d1d3d67800edb45bea4bb63ddf1d28bec5f89944075a07007d79caad
RUN --mount=type=bind,source=cats-scanner/tool-archives,target=/archives \
    --mount=type=cache,id=cats-go-mod,target=/go/pkg/mod \
    --mount=type=cache,id=cats-go-build,target=/root/.cache/go-build,sharing=locked \
    set -eu; \
    mkdir /out; \
    archive="/archives/dockle_${DOCKLE_VERSION}_Linux-64bit.tar.gz"; \
    if [ -f "$archive" ]; then \
      echo "$DOCKLE_SHA256  $archive" | sha256sum -c -; \
      tar -xzf "$archive" -C /out dockle; \
    else \
      grep -Fw "github.com/goodwithtech/dockle v$DOCKLE_VERSION" go.mod; \
      sha256sum go.mod go.sum > /tmp/locks; \
      go mod vendor; sha256sum -c /tmp/locks; go mod verify; \
      cd vendor/github.com/goodwithtech; \
      grep -Fq '"github.com/containers/image/v5/transports/alltransports"' dockle/pkg/run.go; \
      grep -Fq '"github.com/containers/image/v5/types"' deckoder/extractor/image/image.go; \
      sed -i 's|"github.com/containers/image/v5/|"go.podman.io/image/v5/|g' \
        dockle/pkg/run.go deckoder/extractor/image/*.go; \
      cd /src; \
      go build -mod=vendor -trimpath \
        -ldflags="-s -w -X github.com/goodwithtech/dockle/pkg.version=$DOCKLE_VERSION" \
        -o /out/dockle github.com/goodwithtech/dockle/cmd/dockle; \
      if go version -m /out/dockle | grep -E 'github.com/docker/docker[[:space:]]'; then exit 1; fi; \
    fi; \
    /out/dockle --version

FROM go-builder AS utilities
COPY cats-scanner/utilities/go.mod cats-scanner/utilities/go.sum ./
ARG KIND_VERSION
ARG KIND_SHA256=aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d
RUN --mount=type=bind,source=cats-scanner/tool-archives,target=/archives \
    --mount=type=cache,id=cats-go-mod,target=/go/pkg/mod \
    --mount=type=cache,id=cats-go-build,target=/root/.cache/go-build,sharing=locked \
    set -eu; \
    mkdir /out; \
    go build -mod=readonly -trimpath -ldflags="-s -w" -o /out/ \
      github.com/mikefarah/yq/v4 github.com/johnkerl/miller/v6/cmd/mlr; \
    kind="/archives/kind-v${KIND_VERSION}-linux-amd64"; \
    if [ -f "$kind" ]; then \
      echo "$KIND_SHA256  $kind" | sha256sum -c -; \
      cp "$kind" /out/kind; chmod 0755 /out/kind; \
    else \
      go build -mod=readonly -trimpath -ldflags="-s -w" -o /out/kind sigs.k8s.io/kind; \
    fi; \
    go mod verify; \
    /out/kind version | grep -F "kind v$KIND_VERSION "; \
    /out/yq --version; /out/mlr --version

FROM go-builder AS skopeo-builder
COPY cats-scanner/skopeo/go.mod cats-scanner/skopeo/go.sum ./
RUN --mount=type=cache,id=cats-go-mod,target=/go/pkg/mod \
    --mount=type=cache,id=cats-go-build,target=/root/.cache/go-build,sharing=locked \
    go build -mod=readonly -trimpath -tags "containers_image_openpgp exclude_graphdriver_btrfs exclude_graphdriver_devicemapper" \
      -ldflags="-s -w" -o /out/skopeo go.podman.io/skopeo/cmd/skopeo \
    && go mod verify && /out/skopeo --version

FROM go-builder AS security-tools
ARG GRYPE_VERSION
ARG GRYPE_SHA256
ARG SYFT_VERSION
ARG SYFT_SHA256
ARG TRIVY_VERSION
ARG TRIVY_SHA256
COPY cats-scanner/security-tools ./security-tools
RUN --mount=type=bind,source=cats-scanner/tool-archives,target=/archives \
    --mount=type=cache,id=cats-go-mod,target=/go/pkg/mod \
    --mount=type=cache,id=cats-go-build,target=/root/.cache/go-build,sharing=locked \
    sh /src/security-tools/build.sh

FROM go-builder AS helm-builder
COPY cats-scanner/clients/helm/go.mod cats-scanner/clients/helm/go.sum ./
ARG HELM_VERSION
ARG HELM_SHA256=6cdf79e68da335e67f615c89c9ff090ff4733dbfef5ee8fd5f93ffbdd7460656
RUN --mount=type=bind,source=cats-scanner/tool-archives,target=/archives \
    --mount=type=cache,id=cats-go-mod,target=/go/pkg/mod \
    --mount=type=cache,id=cats-go-build,target=/root/.cache/go-build,sharing=locked \
    set -eu; \
    mkdir /out; \
    archive="/archives/helm-v${HELM_VERSION}-linux-amd64.tar.gz"; \
    if [ -f "$archive" ]; then \
      echo "$HELM_SHA256  $archive" | sha256sum -c -; \
      tar -xzf "$archive" -C /out --strip-components=1 linux-amd64/helm; \
    else \
      grep -Fw "helm.sh/helm/v4 v$HELM_VERSION" go.mod; \
      go build -mod=readonly -trimpath \
        -ldflags="-s -w -X helm.sh/helm/v4/internal/version.version=v$HELM_VERSION" \
        -o /out/helm helm.sh/helm/v4/cmd/helm; \
      go mod verify; \
    fi; \
    /out/helm version --short

FROM go-builder AS kubectl-builder
COPY cats-scanner/clients/kubectl/go.mod cats-scanner/clients/kubectl/go.sum ./
ARG KUBECTL_VERSION
ARG KUBECTL_SHA256=1926169e7cc6b4db41157ea544fb523ef2bf610602d2685839e5628fea9c6cdd
RUN --mount=type=bind,source=cats-scanner/tool-archives,target=/archives \
    --mount=type=cache,id=cats-go-mod,target=/go/pkg/mod \
    --mount=type=cache,id=cats-go-build,target=/root/.cache/go-build,sharing=locked \
    set -eu; \
    mkdir /out; \
    binary="/archives/kubectl-v${KUBECTL_VERSION}-linux-amd64"; \
    if [ -f "$binary" ]; then \
      echo "$KUBECTL_SHA256  $binary" | sha256sum -c -; \
      cp "$binary" /out/kubectl; chmod 0755 /out/kubectl; \
    else \
      grep -Fw "k8s.io/kubernetes v$KUBECTL_VERSION" go.mod; \
      grep -Fw "k8s.io/kubectl v0.${KUBECTL_VERSION#*.}" go.mod; \
      minor="${KUBECTL_VERSION#*.}"; \
      version="k8s.io/client-go/pkg/version"; \
      go build -mod=readonly -trimpath \
        -ldflags="-s -w -X $version.gitVersion=v$KUBECTL_VERSION -X $version.gitMajor=${KUBECTL_VERSION%%.*} -X $version.gitMinor=${minor%%.*} -X $version.gitCommit= -X k8s.io/component-base/version.gitVersion=v$KUBECTL_VERSION" \
        -o /out/kubectl k8s.io/kubernetes/cmd/kubectl; \
      go mod verify; \
    fi; \
    /out/kubectl version --client=true

FROM go-builder AS compose-builder
COPY cats-scanner/clients/compose/go.mod cats-scanner/clients/compose/go.sum ./
ARG COMPOSE_VERSION
ARG COMPOSE_SHA256=cf2713394ca63900da5d00e0be12045634cea93a504e1ab2f2ae24eed7f2d359
RUN --mount=type=bind,source=cats-scanner/tool-archives,target=/archives \
    --mount=type=cache,id=cats-go-mod,target=/go/pkg/mod \
    --mount=type=cache,id=cats-go-build,target=/root/.cache/go-build,sharing=locked \
    set -eu; \
    mkdir /out; \
    binary="/archives/docker-compose-v${COMPOSE_VERSION}-linux-x86_64"; \
    if [ -f "$binary" ]; then \
      echo "$COMPOSE_SHA256  $binary" | sha256sum -c -; \
      cp "$binary" /out/docker-compose; chmod 0755 /out/docker-compose; \
    else \
      grep -Fw "github.com/docker/compose/v5 v$COMPOSE_VERSION" go.mod; \
      go build -mod=readonly -trimpath \
        -ldflags="-s -w -X github.com/docker/compose/v5/internal.Version=v$COMPOSE_VERSION" \
        -o /out/docker-compose github.com/docker/compose/v5/cmd; \
      go mod verify; \
    fi; \
    /out/docker-compose version --short

# Build all three tools from one locked dependency graph. Read release
# versions from go.mod so the linked CLI metadata follows module updates.
# The Docker CLI module has no go.mod. Use its vendor.mod language level
# for cmd/docker, which otherwise defaults to Go 1.16 for +incompatible tags.
FROM go-builder AS moby-builder
COPY cats-scanner/moby/go.mod cats-scanner/moby/go.sum ./
RUN --mount=type=cache,id=cats-go-mod,target=/go/pkg/mod \
    --mount=type=cache,id=cats-go-build,target=/root/.cache/go-build,sharing=locked \
    set -eu; \
    cli=$(go list -mod=readonly -m -f '{{.Version}}' github.com/docker/cli); \
    cli=${cli#v}; \
    buildkit=$(go list -mod=readonly -m -f '{{.Version}}' github.com/moby/buildkit); \
    buildx=$(go list -mod=readonly -m -f '{{.Version}}' github.com/docker/buildx); \
    go build -mod=readonly -trimpath -tags grpcnotrace -gcflags=github.com/docker/cli/cmd/docker=-lang=go1.26 \
      -ldflags="-s -w -X github.com/docker/cli/cli/version.Version=${cli%%+*} -X github.com/docker/cli/cli/version.GitCommit=cats" \
      -o /out/docker github.com/docker/cli/cmd/docker; \
    go build -mod=readonly -trimpath -tags "osusergo netgo static_build seccomp grpcnotrace" \
      -ldflags="-s -w -X github.com/moby/buildkit/version.Version=$buildkit" \
      -o /out/buildkitd github.com/moby/buildkit/cmd/buildkitd; \
    sha256sum go.mod go.sum > /tmp/locks; \
    go mod vendor; sha256sum -c /tmp/locks; go mod verify; \
    src=vendor/github.com/docker/buildx/store/util.go; \
    grep -Fq '"github.com/docker/docker/pkg/namesgenerator"' "$src"; \
    grep -Fq 'name = namesgenerator.GetRandomName(i)' "$src"; \
    grep -Fq 'for i := range 6 {' "$src"; \
    sed -i -e 's|github.com/docker/docker/pkg/namesgenerator|github.com/moby/buildkit/identity|' \
           -e 's|for i := range 6 {|for range 6 {|' \
           -e 's|name = namesgenerator.GetRandomName(i)|name = "builder-" + identity.NewID()|' "$src"; \
    go build -mod=vendor -trimpath \
      -ldflags="-s -w -X github.com/docker/buildx/version.Version=$buildx" \
      -o /out/docker-buildx github.com/docker/buildx/cmd/buildx; \
    if go version -m /out/docker-buildx | grep -E 'github.com/docker/docker[[:space:]]'; then exit 1; fi; \
    /out/docker --version; /out/buildkitd --version; /out/docker-buildx version

# BuildKit's OCI worker needs runc with seccomp. The distro binary embeds
# an independent Go dependency graph that apk upgrade cannot update.
FROM go-builder AS runc-builder
RUN apk add --no-cache gcc musl-dev pkgconf libseccomp-dev
COPY cats-scanner/runc/go.mod cats-scanner/runc/go.sum ./
RUN --mount=type=cache,id=cats-go-mod,target=/go/pkg/mod \
    --mount=type=cache,id=cats-go-build,target=/root/.cache/go-build,sharing=locked \
    set -eu; \
    CGO_ENABLED=1 go build -mod=readonly -trimpath -buildmode=pie \
      -tags "seccomp urfave_cli_no_template godbus_no_tcp" -ldflags="-s -w" \
      -o /out/runc github.com/opencontainers/runc; \
    go mod verify; /out/runc --version

FROM ${BASE_IMAGE} AS validation-loadbalancer
# The validation bundle is acquired only while building the image.
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates python3 py3-yaml skopeo
COPY cats-scanner/certs /usr/local/share/ca-certificates
RUN update-ca-certificates
COPY cats-scanner/tool-archives /opt/catscan/tool-archives
COPY cats-scanner/build-loadbalancer-bundle.py /usr/local/bin/build-loadbalancer-bundle.py
COPY cats-scanner/build-ingress-bundle.py /usr/local/bin/build-ingress-bundle.py
RUN python3 /usr/local/bin/build-loadbalancer-bundle.py \
      /opt/catscan/tool-archives /opt/cats/validation/loadbalancer \
    && python3 /usr/local/bin/build-ingress-bundle.py \
      /opt/catscan/tool-archives /opt/cats/validation/ingress

FROM ${BASE_IMAGE}
COPY --from=validation-loadbalancer /opt/cats/validation/loadbalancer /opt/cats/validation/loadbalancer
COPY --from=validation-loadbalancer /opt/cats/validation/ingress /opt/cats/validation/ingress

ARG CATS_SCANNER_VERSION=0.1.0
ARG GRYPE_VERSION
ARG SYFT_VERSION
ARG TRIVY_VERSION
ARG DOCKLE_VERSION
ARG HELM_VERSION
ARG KIND_VERSION
ARG KUBECTL_VERSION
ARG COPA_VERSION=0.16.0
ARG COPA_SHA256=49fcebeaf5456b7aaaf9f9d2d03d89601e87138107d6567dd1e7b19ad81fa196
ARG COMPOSE_VERSION
ARG GRYPE_DB_UPDATE_URL=https://grype.anchore.io/databases/v6/latest.json
ARG GRYPE_DB_REFRESH=unset
ARG TARGETARCH=amd64

LABEL org.opencontainers.image.title="CatScan" \
      org.opencontainers.image.description="CATS offline container scanning runner image" \
      org.opencontainers.image.version="${CATS_SCANNER_VERSION}" \
      cats.grype.version="${GRYPE_VERSION}" \
      cats.syft.version="${SYFT_VERSION}" \
      cats.trivy.version="${TRIVY_VERSION}" \
      cats.dockle.version="${DOCKLE_VERSION}" \
      cats.helm.version="${HELM_VERSION}" \
      cats.kind.version="${KIND_VERSION}" \
      cats.kubectl.version="${KUBECTL_VERSION}" \
      cats.compose.version="${COMPOSE_VERSION}" \
      cats.copa.version="${COPA_VERSION}"

# Workers use a separate engine. Keep the CLI, buildx and the standalone BuildKit worker.
RUN apk upgrade --no-cache && apk add --no-cache \
      bash \
      bubblewrap \
      ca-certificates \
      coreutils \
      curl \
      libseccomp \
      git \
      grep \
      gzip \
      jq \
      python3 \
      py3-yaml \
      sed \
      containers-common \
      tar \
      unzip \
      util-linux \
      zstd \
    && command -v wget

# Place one PEM-encoded enterprise CA bundle (or individual public *.crt
# files) in certs/. A bundle may contain both roots and the intermediate.
# Trust is installed before pinned tools are downloaded.
COPY cats-scanner/certs /usr/local/share/ca-certificates
RUN find /usr/local/share/ca-certificates -type f -name '*.crt' -exec chmod 0644 {} \; \
    && update-ca-certificates \
    && if [ -f /usr/local/share/ca-certificates/host-ca-bundle.crt ]; then \
         cat /usr/local/share/ca-certificates/host-ca-bundle.crt >> /etc/ssl/certs/ca-certificates.crt; \
       fi

ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt

# Use patched builds by default and verify any supplied upstream archives.
COPY --from=utilities /out/kind /usr/local/bin/kind
COPY --from=security-tools --chmod=0755 /out/ /usr/local/bin/
COPY --from=helm-builder --chmod=0755 /out/helm /usr/local/bin/
COPY --from=kubectl-builder --chmod=0755 /out/kubectl /usr/local/bin/
COPY --from=compose-builder --chmod=0755 /out/docker-compose /usr/local/bin/
RUN --mount=type=bind,source=cats-scanner/tool-archives,target=/opt/catscan/tool-archives \
    set -eux; \
    test "$TARGETARCH" = "amd64"; \
    copa_archive="copa_${COPA_VERSION}_linux_amd64.tar.gz"; \
    if [ -f "/opt/catscan/tool-archives/${copa_archive}" ]; then \
      cp "/opt/catscan/tool-archives/${copa_archive}" "/tmp/${copa_archive}"; \
    else \
      curl --fail --location --silent --show-error \
        "https://github.com/project-copacetic/copacetic/releases/download/v${COPA_VERSION}/${copa_archive}" \
        --output "/tmp/${copa_archive}"; \
    fi; \
    echo "${COPA_SHA256}  /tmp/${copa_archive}" | sha256sum -c -; \
    tar -xzf "/tmp/${copa_archive}" -C /tmp copa; \
    install -m 0755 /tmp/copa /usr/local/bin/copa; \
    rm /tmp/copa "/tmp/${copa_archive}"; \
    trivy --version; \
    helm version --short; \
    kind version; \
    kubectl version --client=true; \
    copa --version

COPY cats-scanner/catscan-version /usr/local/bin/catscan-version
COPY cats-scanner/LICENSE /opt/cats/LICENSE
RUN bash -c 'if LC_ALL=C od -An -t x1 /usr/local/bin/catscan-version | grep -w 0d >/dev/null; then echo "CR byte in catscan-version" >&2; exit 1; fi; bash -n /usr/local/bin/catscan-version'
RUN chmod 0755 /usr/local/bin/catscan-version

# Prepare the Grype database while building the image. A pre-populated archive
# in the context supports a disconnected final build; otherwise the connected
# build stage downloads a current snapshot from the configured endpoint.
COPY cats-scanner/grype-db /opt/catscan/grype-db
COPY cats-scanner/catscan-validate-offline-release /usr/local/bin/catscan-validate-offline-release
RUN bash -c 'if LC_ALL=C od -An -t x1 /usr/local/bin/catscan-validate-offline-release | grep -w 0d >/dev/null; then echo "CR byte in offline validator" >&2; exit 1; fi; bash -n /usr/local/bin/catscan-validate-offline-release'
RUN set -eux; \
    echo "Refreshing Grype database (token=${GRYPE_DB_REFRESH})"; \
    if [ -s /opt/catscan/grype-db/grype-vuln-db.tar.zst ]; then \
      GRYPE_DB_CACHE_DIR=/opt/catscan/grype-db GRYPE_DB_AUTO_UPDATE=false grype db import /opt/catscan/grype-db/grype-vuln-db.tar.zst; \
      if [ ! -s /opt/catscan/grype-db/latest.json ]; then \
        metadata_file="$(find /opt/catscan/grype-db -type f -name metadata.json -size +0c -print -quit)"; \
        [ -n "$metadata_file" ] && cp "$metadata_file" /opt/catscan/grype-db/latest.json; \
      fi; \
    elif find /opt/catscan/grype-db -type f -name vulnerability.db -size +0c -print -quit | grep -q .; then \
      echo "Using pre-populated Grype database from the build context"; \
      if [ ! -s /opt/catscan/grype-db/latest.json ]; then \
        metadata_file="$(find /opt/catscan/grype-db -type f -name metadata.json -size +0c -print -quit)"; \
        [ -n "$metadata_file" ] && cp "$metadata_file" /opt/catscan/grype-db/latest.json; \
      fi; \
    else \
      rm -f /opt/catscan/grype-db/latest.json; \
      curl --fail --location --retry 3 --silent --show-error \
        "${GRYPE_DB_UPDATE_URL}" \
        --output /opt/catscan/grype-db/latest.json; \
      GRYPE_DB_CACHE_DIR=/opt/catscan/grype-db \
        GRYPE_DB_UPDATE_URL="${GRYPE_DB_UPDATE_URL}" \
        GRYPE_DB_AUTO_UPDATE=true \
        grype db update; \
    fi; \
    find /opt/catscan/grype-db -type d -exec chmod 0755 {} +; \
    find /opt/catscan/grype-db -type f -exec chmod 0644 {} +; \
    chmod 0755 /usr/local/bin/catscan-validate-offline-release

ENV CATS_SCANNER_VERSION=${CATS_SCANNER_VERSION} \
    CATS_SCANNING_ROOT=/opt/cats/scanning \
    GRYPE_DB_CACHE_DIR=/opt/catscan/grype-db \
    GRYPE_DB_UPDATE_URL=${GRYPE_DB_UPDATE_URL} \
    GRYPE_DB_AUTO_UPDATE=false \
    GRYPE_DB_REQUIRE_UPDATE_CHECK=false \
    GRYPE_DB_VALIDATE_AGE=false \
    GRYPE_CHECK_FOR_APP_UPDATE=false \
    SYFT_CHECK_FOR_APP_UPDATE=false \
    GRYPE_DB_METADATA=/opt/catscan/grype-db/latest.json

# A per-build refresh token forces a clean, current release DB. Bind the optional
# disconnected input only for this step so it cannot leak into an image layer.
ENV TRIVY_CACHE_DIR=/opt/catscan/trivy-cache
COPY --chmod=0755 cats-scanner/catscan-trivy-db /usr/local/bin/catscan-trivy-db
ARG TRIVY_DB_REFRESH
RUN --mount=type=bind,source=cats-scanner/trivy-cache,target=/tmp/trivy-input \
    catscan-trivy-db prepare /tmp/trivy-input/db
RUN --network=none /usr/local/bin/catscan-validate-offline-release

COPY cats-scanner/helm-cache /opt/catscan/helm
RUN mkdir -p \
      /opt/catscan/helm/cache \
      /opt/catscan/helm/config \
      /opt/catscan/helm/data \
    && chmod -R a+rwX /opt/catscan/helm

ENV TRIVY_SKIP_CHECK_UPDATE=true \
    TRIVY_SKIP_DB_UPDATE=true \
    TRIVY_SKIP_JAVA_DB_UPDATE=true \
    HELM_CACHE_HOME=/opt/catscan/helm/cache \
    HELM_CONFIG_HOME=/opt/catscan/helm/config \
    HELM_DATA_HOME=/opt/catscan/helm/data

COPY --from=moby-builder /out/docker /out/buildkitd /usr/bin/
COPY --from=runc-builder /out/runc /usr/bin/
COPY --from=moby-builder /out/docker-buildx /usr/libexec/docker/cli-plugins/docker-buildx
RUN ln -s /usr/local/bin/docker-compose /usr/libexec/docker/cli-plugins/docker-compose && \
    test "$(docker compose version --short)" = "$(docker-compose version --short)"
COPY --from=utilities /out/yq /out/mlr /usr/bin/
COPY --from=skopeo-builder /out/skopeo /usr/bin/skopeo
RUN buildkitd --version && runc --version && docker --version && docker buildx version && skopeo --version && kind version && yq --version && mlr --version
COPY --from=dockle-builder --chmod=0755 /out/dockle /usr/local/bin/dockle
COPY cats-scanner/catscan-import-grype-db /usr/local/bin/catscan-import-grype-db
COPY cats-scanner/catscan-trivy-config /usr/local/bin/catscan-trivy-config
COPY cats-scanner/catscan-self-test /usr/local/bin/catscan-self-test
COPY cats-scanner/smoke /opt/catscan/smoke
RUN bash -c 'for f in /usr/local/bin/catscan-import-grype-db /usr/local/bin/catscan-trivy-config /usr/local/bin/catscan-self-test; do if LC_ALL=C od -An -t x1 "$f" | grep -w 0d >/dev/null; then echo "CR byte in runtime script: $f" >&2; exit 1; fi; bash -n "$f" || exit; done'
RUN chmod 0755 \
      /usr/local/bin/catscan-import-grype-db \
      /usr/local/bin/catscan-trivy-config \
      /usr/local/bin/catscan-self-test

# Shared stdlib-only offline actions are also available to standalone scans.
COPY portal/app/rendering.py portal/app/scan_runtime.py portal/app/scanner_actions.py portal/app/scanner_inputs.py /app/app/
COPY portal/app/helm_assessment.py portal/app/helm_assessment_rules.py portal/app/helm_assessment_sources.py portal/app/oci_transport.py portal/app/deployment_bundle.py /app/app/
COPY portal/app/action_supervisor.py portal/app/helm_coverage.py /app/app/
COPY portal/app/scanner_errors.py /app/app/
RUN touch /app/app/__init__.py
COPY scanning-main/scripts /opt/cats/scanning/scripts
COPY deploy/verify-worker-tools.py /tmp/verify-worker-tools.py
RUN python3 /tmp/verify-worker-tools.py "${HELM_VERSION}" "${KUBECTL_VERSION}" "${COMPOSE_VERSION}" \
    && rm /tmp/verify-worker-tools.py
ENV PYTHONPATH=/app CATS_SCANNING_ROOT=/opt/cats/scanning
WORKDIR /workspace
CMD ["bash"]
