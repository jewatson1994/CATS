ARG BASE_IMAGE=alpine:3.24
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
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=https://proxy.golang.org

FROM go-builder AS dockle-builder
COPY cats-scanner/dockle/go.mod cats-scanner/dockle/go.sum ./
ARG DOCKLE_VERSION
ARG DOCKLE_SHA256=8bfc9183d1d3d67800edb45bea4bb63ddf1d28bec5f89944075a07007d79caad
RUN --mount=type=bind,source=cats-scanner/tool-archives,target=/archives \
    set -eu; \
    mkdir /out; \
    archive="/archives/dockle_${DOCKLE_VERSION}_Linux-64bit.tar.gz"; \
    if [ -f "$archive" ]; then \
      echo "$DOCKLE_SHA256  $archive" | sha256sum -c -; \
      tar -xzf "$archive" -C /out dockle; \
    else \
      grep -Fw "github.com/goodwithtech/dockle v$DOCKLE_VERSION" go.mod; \
      go build -mod=readonly -trimpath \
        -ldflags="-s -w -X github.com/goodwithtech/dockle/pkg.version=$DOCKLE_VERSION" \
        -o /out/dockle github.com/goodwithtech/dockle/cmd/dockle; \
      go mod verify; \
    fi; \
    /out/dockle --version

FROM go-builder AS utilities
COPY cats-scanner/utilities/go.mod cats-scanner/utilities/go.sum ./
ARG KIND_VERSION
ARG KIND_SHA256=aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d
RUN --mount=type=bind,source=cats-scanner/tool-archives,target=/archives \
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
RUN go build -mod=readonly -trimpath -tags "containers_image_openpgp exclude_graphdriver_btrfs exclude_graphdriver_devicemapper" \
      -ldflags="-s -w" -o /out/skopeo go.podman.io/skopeo/cmd/skopeo \
    && go mod verify && /out/skopeo --version

FROM moby/buildkit:v0.35.2@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c AS buildkit
FROM docker/buildx-bin:0.39.1@sha256:65035f720fc63f266620394a62edcde2318b3611ceb50b77af984578d011a0d6 AS buildx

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
ARG GRYPE_VERSION=0.124.0
ARG GRYPE_SHA256=eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe
ARG SYFT_VERSION=1.58.0
ARG SYFT_SHA256=8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8
ARG TRIVY_VERSION=0.77.0
ARG TRIVY_SHA256=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
ARG DOCKLE_VERSION
ARG HELM_VERSION=4.3.3
ARG HELM_SHA256=6cdf79e68da335e67f615c89c9ff090ff4733dbfef5ee8fd5f93ffbdd7460656
ARG KIND_VERSION
ARG KUBECTL_VERSION=1.38.0
ARG KUBECTL_SHA256=1926169e7cc6b4db41157ea544fb523ef2bf610602d2685839e5628fea9c6cdd
ARG COPA_VERSION=0.16.0
ARG COPA_SHA256=49fcebeaf5456b7aaaf9f9d2d03d89601e87138107d6567dd1e7b19ad81fa196
ARG COMPOSE_VERSION=5.8.1
ARG COMPOSE_SHA256=cf2713394ca63900da5d00e0be12045634cea93a504e1ab2f2ae24eed7f2d359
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
      docker-cli \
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
      wget \
      zstd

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

# A disconnected build can supply these exact archives in tool-archives/. If
# they are absent, the immutable version URLs are downloaded and then checked
# against the pinned SHA-256 values above. CATScan currently targets amd64,
# matching the GitLab runner and production VM architecture.
COPY --from=utilities /out/kind /usr/local/bin/kind
RUN --mount=type=bind,source=cats-scanner/tool-archives,target=/opt/catscan/tool-archives \
    set -eux; \
    test "$TARGETARCH" = "amd64"; \
    for tool in syft grype; do \
      if [ "$tool" = syft ]; then version="$SYFT_VERSION"; checksum="$SYFT_SHA256"; \
      else version="$GRYPE_VERSION"; checksum="$GRYPE_SHA256"; fi; \
      archive="${tool}_${version}_linux_amd64.tar.gz"; \
      if [ -f "/opt/catscan/tool-archives/${archive}" ]; then \
        cp "/opt/catscan/tool-archives/${archive}" "/tmp/${archive}"; \
      else \
        curl --fail --location --silent --show-error \
          "https://github.com/anchore/${tool}/releases/download/v${version}/${archive}" \
          --output "/tmp/${archive}"; \
      fi; \
      echo "${checksum}  /tmp/${archive}" | sha256sum -c -; \
      tar -xzf "/tmp/${archive}" -C /tmp "$tool"; \
      install -m 0755 "/tmp/$tool" "/usr/local/bin/$tool"; \
      rm "/tmp/${archive}" "/tmp/$tool"; \
    done; \
    trivy_archive="trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"; \
    if [ -f "/opt/catscan/tool-archives/${trivy_archive}" ]; then \
      cp "/opt/catscan/tool-archives/${trivy_archive}" "/tmp/${trivy_archive}"; \
    else \
      curl --fail --location --silent --show-error \
        "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/${trivy_archive}" \
        --output "/tmp/${trivy_archive}"; \
    fi; \
    echo "${TRIVY_SHA256}  /tmp/${trivy_archive}" | sha256sum -c -; \
    tar -xzf "/tmp/${trivy_archive}" -C /tmp trivy; \
    install -m 0755 /tmp/trivy /usr/local/bin/trivy; \
    helm_archive="helm-v${HELM_VERSION}-linux-amd64.tar.gz"; \
    if [ -f "/opt/catscan/tool-archives/${helm_archive}" ]; then \
      cp "/opt/catscan/tool-archives/${helm_archive}" "/tmp/${helm_archive}"; \
    else \
      curl --fail --location --silent --show-error \
        "https://get.helm.sh/${helm_archive}" \
        --output "/tmp/${helm_archive}"; \
    fi; \
    echo "${HELM_SHA256}  /tmp/${helm_archive}" | sha256sum -c -; \
    tar -xzf "/tmp/${helm_archive}" -C /tmp; \
    install -m 0755 /tmp/linux-amd64/helm /usr/local/bin/helm; \
    kubectl_binary="kubectl-v${KUBECTL_VERSION}-linux-amd64"; \
    if [ -f "/opt/catscan/tool-archives/${kubectl_binary}" ]; then \
      cp "/opt/catscan/tool-archives/${kubectl_binary}" "/tmp/${kubectl_binary}"; \
    else \
      curl --fail --location --silent --show-error \
        "https://dl.k8s.io/v${KUBECTL_VERSION}/bin/linux/amd64/kubectl" \
        --output "/tmp/${kubectl_binary}"; \
    fi; \
    echo "${KUBECTL_SHA256}  /tmp/${kubectl_binary}" | sha256sum -c -; \
    install -m 0755 "/tmp/${kubectl_binary}" /usr/local/bin/kubectl; \
    compose_binary="docker-compose-v${COMPOSE_VERSION}-linux-x86_64"; \
    if [ -f "/opt/catscan/tool-archives/${compose_binary}" ]; then \
      cp "/opt/catscan/tool-archives/${compose_binary}" /tmp/docker-compose; \
    else \
      curl --fail --location --retry 3 --silent --show-error \
        "https://github.com/docker/compose/releases/download/v${COMPOSE_VERSION}/docker-compose-linux-x86_64" \
        --output /tmp/docker-compose; \
    fi; \
    echo "${COMPOSE_SHA256}  /tmp/docker-compose" | sha256sum -c -; \
    install -m 0755 /tmp/docker-compose /usr/local/bin/docker-compose; \
    rm /tmp/docker-compose; \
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
    rm -rf /tmp/trivy /tmp/copa "/tmp/${trivy_archive}" /tmp/linux-amd64 "/tmp/${helm_archive}" "/tmp/${kubectl_binary}" "/tmp/${copa_archive}"; \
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

COPY --from=buildkit /usr/bin/buildkitd /usr/bin/buildkitd
COPY --from=buildx /buildx /usr/libexec/docker/cli-plugins/docker-buildx
COPY --from=utilities /out/yq /out/mlr /usr/bin/
COPY --from=skopeo-builder /out/skopeo /usr/bin/skopeo
RUN buildkitd --version && docker buildx version && skopeo --version && kind version && yq --version && mlr --version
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
