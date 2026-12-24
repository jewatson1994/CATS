#!/bin/sh
# Run inside the pinned Go builder. An offline release archive wins when present.
set -eu
mkdir -p /out

build_tool() {
    tool=$1 version=$2 checksum=$3 module=$4
    archive="/archives/${tool}_${version}_linux_amd64.tar.gz"
    version_symbol=main.version
    if [ "$tool" = trivy ]; then
        archive="/archives/trivy_${version}_Linux-64bit.tar.gz"
        version_symbol=github.com/aquasecurity/trivy/pkg/version/app.ver
    fi
    if [ -f "$archive" ]; then
        echo "$checksum  $archive" | sha256sum -c -
        tar -xzf "$archive" -C /out "$tool"
    else
        cd "/src/security-tools/$tool"
        grep -Fw "$module v$version" go.mod
        go build -mod=readonly -trimpath -tags "containers_image_openpgp exclude_graphdriver_btrfs" \
            -ldflags="-s -w -X $version_symbol=$version" -o "/out/$tool" "$module/cmd/$tool"
        go mod verify
    fi
    "/out/$tool" --version | grep -F "$version"
}

build_tool syft "$SYFT_VERSION" "$SYFT_SHA256" github.com/anchore/syft
build_tool grype "$GRYPE_VERSION" "$GRYPE_SHA256" github.com/anchore/grype
build_tool trivy "$TRIVY_VERSION" "$TRIVY_SHA256" github.com/aquasecurity/trivy
