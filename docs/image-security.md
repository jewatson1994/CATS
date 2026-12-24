# CATS image security

## When checks run

- Pull requests run the frontend, Python, scanner, chart and runtime tests. Both Linux images are built and tested using the checked-in intelligence fixture. The job compares the staged index with the currently published `latest`. Ordinary remediation PRs can move forward with a complete report that still shows blockers. Automated dependency PRs must pass the release policy.
- The daily audit pulls the published index, scans both architectures without starting either image, and fails on release blockers. It does not rebuild or publish images. See [dependency maintenance](dependency-maintenance.md) for daily update proposals and the repository settings needed to enable automatic PRs.
- At 8 pm New York time on Sunday, or on a manual dispatch from `main`, the release job refreshes and signs intelligence, including VEX, KEV and EPSS. Clean builds refresh the base images, operating system packages and offline scanner databases. The job exercises the actual image before it can promote the tested digest. A push to `main` runs application checks only.

## Registry certificates

The packaged Python runtime checks registry certificates with strict TLS verification. Before upgrading, verify that internal CAs issue certificates with the correct subject alternative names, authority key identifiers and a complete issuer chain. CA certificates should include subject key identifiers, critical CA basic constraints and key usage permitting certificate signing. Reissue incomplete certificates and add the issuer to CATS trust settings. Each build checks a local registry and token service, including rejection of an untrusted issuer and a wrong hostname.

## Release policy

The full AMD64 distribution and the ARM64 runtime agent must both pass. The audit uses independent, checksum-verified scanner binaries and one database snapshot for both images in a comparison. It checks the manifest and configuration digests, requires populated inventories and rejects missing evidence, invalid KEV data, scanner databases over 48 hours old or a KEV feed over 30 days old.

| Finding | Result |
| --- | --- |
| CISA Known Exploited Vulnerabilities entry, any severity | Block, no exception |
| Critical, with or without a fix | Block |
| High with a listed fix | Block |
| High with no listed fix | Warn |
| Other findings | Retain in report |

Use the `cats-image-security` artifact from Actions. Start with `summary.md` and inspect `report.json` for installed versions, available fixes, paths, affected platforms, and CVEs gained or cleared. Each architecture has Trivy and Grype output plus Syft and CycloneDX inventories. Unique CVEs count each CVE ID once within the indicated scope. Severity columns count distinct advisory, package and version combinations per architecture, taking the higher severity across tools. A dependency in several binaries may have several paths in one row. A reported fix for a Go module can require rebuilding its parent CLI.

Remediate by upgrading the affected package or rebuilding the tool with reviewed module pins. Keep Go dependency checksums and tool versions synchronized. Submit changes through a PR and check both architectures. An archive provided for disconnected builds must match its pinned hash. The resulting custom image needs its own scan.

If Cyber approves a temporary exception, submit a reviewed entry in [image-exceptions.json](../.github/image-exceptions.json) with the exact `arch`, `id`, `package` and `version` from the report, plus `owner`, `ticket`, `reason` and a timezone-aware ISO 8601 `expires` within 30 days. Expired or invalid entries fail the job. Exceptions remain visible in the report. The default list is empty.

## Verify a release

A passing release copies the tested index under a build tag, signs its digest using GitHub's OIDC identity, and verifies that signature before advancing the release aliases. A failed run leaves the previous `latest` available. Check the run summary for the index digest and verify that specific digest before transferring images to an offline site.

```sh
cosign verify \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/jewatson1994/CATS/.github/workflows/test-and-package-cats.yml@refs/heads/main \
  "ghcr.io/jewatson1994/cats-tool@${DIGEST:?set DIGEST to the full sha256 digest}"
```

The signature check applies to releases built by this workflow. Retain the digest and evidence alongside the offline delivery. The audit is a snapshot of known package findings. It cannot establish that an image is vulnerability-free.
