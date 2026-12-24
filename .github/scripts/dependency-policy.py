"""Fail closed to review-only PRs unless GitHub enforces compatibility on main."""

import json
import os
import subprocess


def protected(repo, rules):
    if not (repo.get("allow_auto_merge") and repo.get("allow_squash_merge")):
        return False
    if not any(rule["type"] == "pull_request" for rule in rules):
        return False
    for rule in rules:
        if rule["type"] != "required_status_checks":
            continue
        params = rule["parameters"]
        if not params.get("strict_required_status_checks_policy"):
            continue
        for check in params["required_status_checks"]:
            # A status with the same name from an arbitrary app is insufficient.
            if check["context"] == "Dependency compatibility" and check.get("integration_id") == 15368:
                return True
    return False


def api(path):
    return json.loads(subprocess.check_output(["gh", "api", f"repos/{os.environ['GITHUB_REPOSITORY']}{path}"]))


if __name__ == "__main__":
    try:
        enabled = protected(api(""), api("/rules/branches/main?per_page=100"))
    except (subprocess.CalledProcessError, KeyError, ValueError, TypeError):
        enabled = False
    if not enabled:
        print("::warning::Auto-merge disabled. Check the main ruleset and repository merge settings.")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        print(f"automerge={str(enabled).lower()}", file=output)
