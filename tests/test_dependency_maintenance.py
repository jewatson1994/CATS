"""Offline checks for the dependency workflow's trust boundaries and merge policy."""

import json
from pathlib import Path
import re
import runpy
import subprocess
from unittest.mock import patch

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / ".github/scripts/dependency-policy.py"
protected = runpy.run_path(str(POLICY))["protected"]
WORKFLOW = (ROOT / ".github/workflows/dependency-maintenance.yml").read_text(encoding="utf-8")
CONFIG = json.loads((ROOT / "renovate.json").read_text(encoding="utf-8"))


@pytest.fixture
def settings():
    repo = {"allow_auto_merge": True, "allow_squash_merge": True}
    rules = [
        {"type": "pull_request"},
        {
            "type": "required_status_checks",
            "parameters": {
                "strict_required_status_checks_policy": True,
                "required_status_checks": [{"context": "Dependency compatibility", "integration_id": 15368}],
            },
        },
    ]
    return repo, rules


def test_automatic_merge_requires_strict_protection_and_pr(settings):
    repo, rules = settings
    assert protected(repo, rules)
    assert not protected({}, rules)
    assert not protected(repo, [])
    assert not protected(repo, rules[1:])
    rules[1]["parameters"]["strict_required_status_checks_policy"] = False
    assert not protected(repo, rules)


@pytest.mark.parametrize(
    "publisher,check",
    [(None, "Dependency compatibility"), (1, "Dependency compatibility"), (15368, "Other CI")],
)
def test_check_name_and_publisher_must_both_match(settings, publisher, check):
    repo, rules = settings
    rules[1]["parameters"]["required_status_checks"] = [{"context": check, "integration_id": publisher}]
    assert not protected(repo, rules)


def test_protection_lookup_failure_leaves_review_only_prs(tmp_path, monkeypatch):
    output = tmp_path / "output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("GITHUB_REPOSITORY", "example/cats")
    with patch("subprocess.check_output", side_effect=subprocess.CalledProcessError(1, "gh")):
        runpy.run_path(str(POLICY), run_name="__main__")
    assert output.read_text().strip() == "automerge=false"


def test_bot_is_main_only_and_fails_closed():
    flow = yaml.load(WORKFLOW, Loader=yaml.BaseLoader)
    assert set(flow["on"]) == {"schedule", "workflow_dispatch"}
    assert set(flow["permissions"].values()) == {"read"}
    job = flow["jobs"]["update"]
    assert job["if"] == "github.ref == 'refs/heads/main'"
    assert job["environment"] == "dependency-maintenance"
    for step in job["steps"]:
        if "uses" in step:
            assert re.fullmatch(r"[^@]+@[a-f0-9]{40}", step["uses"])
    assert "RENOVATE_DRY_RUN=full" in WORKFLOW
    assert "RENOVATE_FORCE='{\"automerge\":false}'" in WORKFLOW
    assert "steps.policy.outputs.automerge == 'true'" in WORKFLOW
    assert "--match-head-commit" in WORKFLOW
    assert "--allow-major" not in WORKFLOW


def test_only_patch_and_minor_updates_can_auto_merge():
    assert CONFIG["automerge"] is False
    assert CONFIG["automergeType"] == "pr"
    assert CONFIG["separateMajorMinor"]
    assert not CONFIG["vulnerabilityAlerts"].get("automerge")
    enabled = [rule for rule in CONFIG["packageRules"] if rule.get("automerge")]
    assert enabled == [{"matchUpdateTypes": ["patch", "minor"], "automerge": True}]


def test_custom_managers_find_matching_pins():
    # Translate only the named capture syntax from RE2 to Python.
    pnpm, image, alpine = (
        re.compile(manager["matchStrings"][0].replace("(?<", "(?P<"))
        for manager in CONFIG["customManagers"]
    )
    package_manager = json.loads((ROOT / "portal/frontend/package.json").read_text())["packageManager"]
    for path in [
        "portal/Dockerfile",
        "portal/Dockerfile.replica",
        "cats-image/Dockerfile.all-in-one",
        ".github/workflows/audit-forwarding.yml",
        ".github/workflows/test-and-package-cats.yml",
    ]:
        assert pnpm.findall((ROOT / path).read_text(encoding="utf-8")) == [package_manager.split("@")[1]]
    assert image.search(WORKFLOW)["depName"] == "ghcr.io/renovatebot/renovate"
    compose = (ROOT / "cats-scanner/compose.yaml").read_text(encoding="utf-8")
    base = alpine.search(compose)
    image = f"{base['depName']}:{base['currentValue']}"
    if base["currentDigest"]:
        image += f"@{base['currentDigest']}"
    dockerfile = (ROOT / "cats-scanner/Dockerfile").read_text(encoding="utf-8")
    assert f"ARG BASE_IMAGE={image}" in dockerfile.splitlines()


@pytest.mark.parametrize(
    "directory,module",
    [
        ("cats-scanner/dockle", "github.com/goodwithtech/dockle"),
        ("cats-image/cosign", "github.com/sigstore/cosign/v2"),
        ("cats-scanner/utilities", "sigs.k8s.io/kind"),
        ("cats-scanner/clients/kubectl", "k8s.io/kubernetes"),
        ("cats-scanner/clients/helm", "helm.sh/helm/v4"),
        ("cats-scanner/clients/compose", "github.com/docker/compose/v5"),
        ("cats-scanner/security-tools/grype", "github.com/anchore/grype"),
        ("cats-scanner/security-tools/syft", "github.com/anchore/syft"),
        ("cats-scanner/security-tools/trivy", "github.com/aquasecurity/trivy"),
    ],
)
def test_renovate_does_not_duplicate_tool_updates(directory, module):
    assert "gomod" in CONFIG["enabledManagers"]
    assert any(
        rule.get("enabled") is False
        and rule.get("matchManagers") == ["gomod"]
        and f"{directory}/go.mod" in rule.get("matchFileNames", [])
        and module in rule.get("matchDepNames", [])
        for rule in CONFIG["packageRules"]
    )
    for name in ("go.mod", "go.sum"):
        assert f"{directory}/{name}" in WORKFLOW


def test_kubectl_staging_modules_stay_with_the_cli_release():
    path = "cats-scanner/clients/kubectl/go.mod"
    modules = re.findall(r"^\s+(k8s\.io/\S+) v\S+$", (ROOT / path).read_text(), re.M)
    exclusions = {
        name
        for rule in CONFIG["packageRules"]
        if rule.get("enabled") is False and rule.get("matchFileNames") == [path]
        for name in rule["matchDepNames"]
    }
    assert "k8s.io/kubectl" in modules
    assert set(modules) == exclusions
