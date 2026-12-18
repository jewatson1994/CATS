from __future__ import annotations

from collections import Counter
import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path, PurePosixPath

import yaml

from .remediation import resource_identity, summarize_configuration_report
from .remediation_delivery import checked_values_files, checked_helm_render_settings
from .rendering import RendererError, helm_template, isolated_runner
from .scanner_actions import scan_configuration


def request_digest(payload: dict) -> str:
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def validate_request(payload: dict) -> None:
    files = payload.get("files")
    if not isinstance(files, dict) or len(files) > 10000:
        raise ValueError("Invalid candidate source files")
    if len(json.dumps(payload).encode()) > 32 * 1024 * 1024:
        raise ValueError("Candidate source exceeds verification limit")
    for name, content in files.items():
        path = PurePosixPath(name)
        if not name or "\\" in name or ":" in name or path.is_absolute() or ".." in path.parts or any(part.startswith(".cats-") for part in path.parts) or not isinstance(content, str):
            raise ValueError("Unsafe candidate source path")
    from .remediation_safety import assert_sources_safe
    assert_sources_safe(files)
    checked_values_files(payload.get("helm_values_files", []), files)
    checked_helm_render_settings((payload.get("service_overview") or {}).get("helm_render_settings"), files,
        render_settings=payload.get("render_settings"), values_files=payload.get("helm_values_files", []))


def _validation_status(checks: dict, required_checks: list) -> str:
    for name in required_checks:
        if checks[name]["status"] not in {"PASS", "NOT_APPLICABLE"}:
            return "FAIL"
    return "PASS"


def validate_candidate(candidate_dir: Path, payload: dict, plan: dict, validation: dict) -> dict:
    """Run available Level 1 tools and keep missing tools explicit."""
    checks = validation["checks"]
    applicability = validation.get("applicability", {"kubernetes": True, "helm": True, "configuration": True})
    has_chart = any(candidate_dir.rglob("Chart.yaml"))
    if has_chart:
        applicability.update(helm=True, kubernetes=True, configuration=True)
        for name in ("helm_lint", "helm_template"):
            if name not in validation["required_checks"]:
                validation["required_checks"].append(name)
    if not applicability["kubernetes"]:
        # Compose and image candidates have no Kubernetes render to validate.
        # Do not parse Compose YAML as Kubernetes or claim its configuration was rescanned.
        for name in ("yaml_parsing", "expected_resources", "kubernetes_schema", "helm_lint", "helm_template", "intended_changes"):
            checks[name] = {"status": "NOT_APPLICABLE", "detail": "No Helm or Kubernetes source is part of this candidate."}
        if payload.get("render_only"):
            return validation
        config_status = "UNAVAILABLE" if applicability.get("configuration") else "NOT_APPLICABLE"
        detail = ("Candidate configuration was not rescanned. Retained Compose/image configuration findings still require review."
                  if applicability.get("configuration") else "No deployment configuration is part of this candidate.")
        for name in ("candidate_security_evidence", "trivy_config_rescan", "cats_policy"):
            checks[name] = {"status": config_status, "detail": detail}
        plan.setdefault("after", {}).update(configuration_findings=None,
            configuration_applicable=bool(applicability.get("configuration")), policy_validation=config_status,
            helm_render="NOT_APPLICABLE")
        _image_scan_check(plan, checks)
        validation["status"] = _validation_status(checks, validation["required_checks"])
        return validation
    # Planning checks describe the original persisted render. Only this attempt's
    # output can establish these checks for the materialized candidate.
    for name in ("yaml_parsing", "expected_resources", "kubernetes_schema"):
        checks[name] = {"status": "FAIL", "detail": "No candidate Kubernetes resources were rendered."}
    instances = checked_helm_render_settings((payload.get("service_overview") or {}).get("helm_render_settings"),
        {path.relative_to(candidate_dir).as_posix() for path in candidate_dir.rglob("*") if path.is_file()},
        render_settings=payload.get("render_settings"),
        values_files=payload.get("helm_values_files", []))
    chart_roots = [candidate_dir / instance["chart_root"] for instance in instances]
    rendered_parts: list[str] = []
    if chart_roots:
        lint_results, template_results = [], []
        for settings in instances:
            chart_root = candidate_dir / settings["chart_root"]
            values_files = settings["values"]
            overrides = [argument for value in values_files for argument in ("--values", str(candidate_dir / value))]
            overrides.extend(argument for value in settings["set"] for argument in ("--set-string", value))
            try:
                isolated_runner("helm", ["lint", str(chart_root), "--namespace", settings["namespace"], *overrides], candidate_dir, timeout=180)
                lint_results.append(True)
            except (RendererError, OSError, ValueError):
                lint_results.append(False)
            try:
                rendered = helm_template(chart_root, source_root=candidate_dir, release=settings["release"],
                    namespace=settings["namespace"], values=[candidate_dir / value for value in values_files],
                    set_values=settings["set"], include_crds=settings["include_crds"])
                rendered_parts.append(rendered["stdout"])
                template_results.append(True)
            except (RendererError, OSError, ValueError):
                template_results.append(False)
        checks["helm_lint"] = {"status": "PASS" if all(lint_results) else "FAIL",
                               "detail": "Validated every discovered chart."}
        checks["helm_template"] = {"status": "PASS" if all(template_results) else "FAIL",
                                   "detail": "Rendered every discovered chart with retained Helm settings."}
    else:
        for raw in sorted(candidate_dir.rglob("*")):
            if raw.suffix in {".yaml", ".yml"} and not raw.name.startswith(".cats-"):
                rendered_parts.append(raw.read_text(encoding="utf-8"))

    rendered_text = "\n---\n".join(rendered_parts)
    if rendered_text:
        from .remediation_safety import assert_sources_safe
        assert_sources_safe({"rendered.yaml": rendered_text})
        try:
            objects = [item for item in yaml.safe_load_all(rendered_text) if isinstance(item, dict) and item.get("kind")]
            checks["yaml_parsing"] = {"status": "PASS" if objects else "FAIL", "detail": f"Parsed {len(objects)} candidate Kubernetes resources."}
            expected_identities = plan.get(
                "validation_expected_resources", plan["before"].get("resource_identities", [])
            )
            expected = Counter(expected_identities)
            actual = Counter(resource_identity(item) for item in objects)
            legacy_release = (
                chart_roots
                and payload.get("render_settings") is None
                and (payload.get("service_overview") or {}).get("helm_render_settings") is None
            )
            if legacy_release:
                # Helm's verification release differs from the original scan's
                # release, so generated names/namespaces can legitimately differ.
                # Portal also compares baseline and candidate renders under the
                # same release to prove exact scope; retain multiplicity here.
                expected = Counter(
                    str(value).split("/")[-2] for value in expected_identities if "/" in str(value)
                )
                actual = Counter(str(item.get("kind")) for item in objects)
            from .remediation_sources import verify_rendered_changes

            checks["intended_changes"] = verify_rendered_changes(
                objects, plan.get("configuration_changes", [])
            )
            if "intended_changes" not in validation["required_checks"]:
                validation["required_checks"].append("intended_changes")
            checks["expected_resources"] = {
                "status": "PASS" if objects and expected <= actual else "FAIL",
                "detail": "Expected resource kinds and counts must remain present in the candidate render."
                if chart_roots
                else "Expected resource identities and counts must remain present in the candidate render.",
            }
            rendered_path = candidate_dir / ".cats-rendered.yaml"
            rendered_path.write_text(rendered_text, encoding="utf-8")
            from .offline_schema import validate_resources
            checks["kubernetes_schema"] = validate_resources(objects)
        except (OSError, yaml.YAMLError) as exc:
            checks["yaml_parsing"] = {"status": "FAIL", "detail": str(exc)}
    if payload.get("render_only"):
        return validation
    checks["candidate_security_evidence"] = {"status": "FAIL", "detail": "Completed configuration scanner evidence is required."}
    if "candidate_security_evidence" not in validation["required_checks"]:
        validation["required_checks"].append("candidate_security_evidence")
    checks["trivy_config_rescan"] = {"status": "FAIL", "detail": "Configuration scanner did not produce valid completed JSON evidence."}
    # Scan the rendered candidate once, not both chart sources and their render.
    scan_target = candidate_dir / ".cats-rendered.yaml"
    if not scan_target.is_file():
        checks["trivy_config_rescan"] = {"status": "FAIL", "detail": "No rendered candidate is available for configuration scanning."}
        validation["status"] = "FAIL"
        return validation
    report_path = candidate_dir / ".cats-config-scan.json"
    try:
        report = scan_configuration(scan_target, report_path, timeout=int(os.getenv("CATS_REMEDIATION_SCAN_TIMEOUT", "600")))
        summary = summarize_configuration_report(report)
        plan.setdefault("after", {}).update(summary)
        checks["candidate_security_evidence"] = {"status": "PASS", "detail": "Completed configuration scanner JSON evidence is valid."}
        checks["trivy_config_rescan"] = {"status": "PASS" if summary["configuration_findings"] == 0 else "FAIL",
            "detail": f"Completed configuration rescan: {summary['configuration_findings']} unresolved findings."}
    except (RendererError, OSError, ValueError, TypeError):
        report_path.unlink(missing_ok=True)
    _image_scan_check(plan, checks)
    plan.setdefault("after", {})["helm_render"] = checks.get("helm_template", {}).get("status", "UNAVAILABLE")
    validation["status"] = _validation_status(checks, validation["required_checks"])
    return validation


def _image_scan_check(plan: dict, checks: dict) -> None:
    if not plan.get("images"):
        checks["vulnerability_rescan"] = {"status": "NOT_APPLICABLE", "detail": "No image references require vulnerability scanning."}
    elif all(_image_scan_evidence(item) for item in plan.get("images", [])):
        checks["vulnerability_rescan"] = {"status": "PASS", "detail": "Every staged image has complete before/after scan receipts bound to its retained archive digest."}
    else:
        checks["vulnerability_rescan"] = {"status": "UNAVAILABLE", "detail": "One or more images have no completed patch-worker scan evidence."}


def _image_scan_evidence(item: dict) -> bool:
    evidence = item.get("scan_evidence")
    digest = item.get("artifact_sha256")
    if (not item.get("candidate") or item.get("patch_status") not in {"PATCHED", "PARTIALLY_PATCHED", "NO_APPLICABLE_FIXES"}
            or not isinstance(evidence, dict) or evidence.get("status") != "complete"
            or not isinstance(digest, str) or not re.fullmatch(r"(?:sha256:)?[0-9a-f]{64}", digest)
            or str(evidence.get("candidate_digest", "")).removeprefix("sha256:") != digest.removeprefix("sha256:")):
        return False
    return all(isinstance(evidence.get(phase), dict) and isinstance(evidence[phase].get("sha256"), str)
               and re.fullmatch(r"sha256:[0-9a-f]{64}", evidence[phase]["sha256"])
               and isinstance(evidence[phase].get("sbom_digest"), str)
               and re.fullmatch(r"sha256:[0-9a-f]{64}", evidence[phase]["sbom_digest"])
               for phase in ("before", "after"))



def execute(payload: dict, output: Path) -> dict:
    validate_request(payload)
    input_digest = request_digest(payload)
    with tempfile.TemporaryDirectory(prefix="candidate-", dir=output.parent) as directory:
        candidate_dir = Path(directory)
        for name, content in payload["files"].items():
            target = candidate_dir / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        plan = payload["plan"]
        validation = validate_candidate(candidate_dir, payload, plan, payload["validation"])
        return {"status": "complete", "attempt_id": payload["attempt_id"],
                "remediation_job_id": payload["remediation_job_id"], "input_digest": input_digest,
                "validation": validation, "after": plan.get("after", {}),
                "rendered": (candidate_dir / ".cats-rendered.yaml").read_text(encoding="utf-8") if (candidate_dir / ".cats-rendered.yaml").is_file() else "",
                "config_scan": (candidate_dir / ".cats-config-scan.json").read_text(encoding="utf-8") if (candidate_dir / ".cats-config-scan.json").is_file() else ""}


def main() -> int:
    config, output = map(Path, sys.argv[1:])
    payload = json.loads(config.read_text(encoding="utf-8"))
    try:
        result = execute(payload, output)
    except Exception as exc:
        result = {"status": "failed", "attempt_id": payload.get("attempt_id"),
                  "remediation_job_id": payload.get("remediation_job_id"), "input_digest": request_digest(payload),
                  "error": "Candidate verification failed: " + type(exc).__name__}
    temporary = output.with_suffix(".tmp")
    temporary.write_text(json.dumps(result), encoding="utf-8")
    temporary.replace(output)
    return 0 if result["status"] == "complete" else 1


if __name__ == "__main__":
    raise SystemExit(main())
