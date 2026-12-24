# Dependency maintenance

[Daily dependency maintenance](../.github/workflows/dependency-maintenance.yml) runs at 06:17 UTC and can be started manually from Actions on `main`. Its two jobs run independently.

- [Renovate](../renovate.json) checks Dockerfiles and Compose images, Python requirements, the frontend manifest and pnpm lockfile, Go modules, and GitHub Actions. It groups pnpm installer pins with the frontend package manager and Alpine base images with the scanner's Compose build argument. GitHub vulnerability alerts prioritize the lowest available fix.
- The [CLI updater](../scripts/update-image-tools.py) maintains the scanner, all-in-one and portal tool versions with their upstream SHA-256 values in a separate PR. It stays within the current major and keeps kubectl on its tested minor. A missing checksum or a changed checksum for an unchanged version stops the update.

| Repository setup | Result |
| --- | --- |
| No App client ID | Read-only discovery using the default token. Check the Actions logs for proposed changes. |
| App installed and configured | The App opens or refreshes PRs. They require manual merge until the rules below are active. |
| App and required checks configured | GitHub can squash-merge patch and minor PRs after compatibility CI and all other branch requirements pass. |

Major upgrades always require review, including security fixes that cross a major version. Renovate leaves digest-only changes and other update types for manual merge. It tracks Skopeo and indirect Go dependencies. Image maintainers control the Go directive. For tools with both source builds and offline archives, the CLI updater keeps the Go module version and checksums aligned with the archive.

## Enable pull requests

1. Install a dedicated, private [GitHub App for Renovate](https://docs.renovatebot.com/modules/platform/github/#running-as-a-github-app) on this repository only. Grant read access to administration, metadata and Dependabot alerts. Grant read and write access to contents, workflows, pull requests, issues, checks and commit statuses. For organization installations, grant read access to members. Give the App no ruleset bypass. Its short-lived token lets the bot update workflow pins and trigger PR checks.
2. Create a GitHub Actions environment named `dependency-maintenance`. Restrict deployment to the `main` branch. Store the App client ID in its environment variable `RENOVATE_CLIENT_ID` and the PEM private key in its environment secret `RENOVATE_PRIVATE_KEY`. Keep the key out of repository-wide secrets and PR jobs.
3. Enable the dependency graph and [Dependabot alerts](https://docs.renovatebot.com/configuration-options/#vulnerabilityalerts) to surface security fixes. Run the workflow manually on `main` and confirm that the App's PR triggers `Dependency compatibility`.

## Enable automatic merging

Allow squash merging and auto-merge in repository settings. In **Settings → Rules → Rulesets**, apply an active branch ruleset to `main`. Require pull requests, require branches to be up to date, and require the `Dependency compatibility` status from the **GitHub Actions** App. Select the publisher explicitly. Do not grant the bot any bypass.

The [policy check](../.github/scripts/dependency-policy.py) leaves PRs for review unless it finds the merge settings, a required PR and the strict status check. A classic protection rule alone, an evaluation-only ruleset or a check open to any publisher will leave the bot in review-only mode. The App cannot inspect every bypass permission. Confirm that it has none and disable any pending auto-merges before relaxing branch rules.

## Verify changes locally

Run these checks from the repository root after installing the [development requirements](../CONTRIBUTING.md#backend-environment). The checksum check contacts upstream publishers.

```sh
python -m pytest --noconftest -q tests/test_dependency_maintenance.py cats-scanner/test_image_tools.py
python -I scripts/update-image-tools.py --check
```

To review a major tool upgrade, run `python -I scripts/update-image-tools.py --tool cosign --allow-major` with the intended tool name on a separate branch. Review the upstream release and checksum changes, then submit the change through the normal PR process.
