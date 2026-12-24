# Optional pinned tool archives

For a disconnected CATScan build, use the version from the corresponding
`ARG <TOOL>_VERSION` in the [Dockerfile](../Dockerfile) in place of `<version>`.
Save the official release files here with these names.

- `syft_<version>_linux_amd64.tar.gz`
- `grype_<version>_linux_amd64.tar.gz`
- `trivy_<version>_Linux-64bit.tar.gz`
- `dockle_<version>_Linux-64bit.tar.gz`
- `helm-v<version>-linux-amd64.tar.gz`
- `kind-v<version>-linux-amd64` from `kind-linux-amd64`
- `kubectl-v<version>-linux-amd64` from `kubectl`
- `copa_<version>_linux_amd64.tar.gz`
- `docker-compose-v<version>-linux-x86_64` from `docker-compose-linux-x86_64`

The Docker build verifies each archive against the SHA-256 value pinned in the
Dockerfile. Do not replace an archive without updating its version and reviewed
checksum together.

For connected builds, leave the CLI archives out. The default build compiles
Syft, Grype, Trivy, Dockle, Helm, kind, kubectl and Compose with locked Go
dependencies. Supplying an archive uses that tool's published binary and its
original dependencies. Copa uses a checksum-verified upstream binary in both
modes. The archive directory alone cannot make the build air-gapped. A build
also needs access to its base images, package repositories and Go modules.
To retain the dependency updates offline, transfer the built image.

Built-in MetalLB 0.16.1 also accepts these offline build inputs:

- `metallb-native-v0.16.1.yaml`
- `metallb-controller-v0.16.1-linux-amd64.tar`
- `metallb-speaker-v0.16.1-linux-amd64.tar`

Built-in ingress-nginx 1.15.1 accepts these offline build inputs:

- `ingress-nginx-kind-v1.15.1.yaml`
- `ingress-nginx-controller-v1.15.1-linux-amd64.tar`
- `ingress-nginx-kube-webhook-certgen-v1.6.9-linux-amd64.tar`

The build scripts pin the upstream manifests and image/config digests and check
each archive layer. See `cats-scanner/README.md` for details. The resulting
bundle is included in the exported CATS image; validators need no registry or
upstream access for provider dependencies.
