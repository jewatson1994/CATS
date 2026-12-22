from __future__ import annotations

import json
import os
import re
import shutil
import signal
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from .admin_config import OS_DEFINITIONS, resolve_policy, validate_policy, write_repository_config
from .signing import SECRET_ENV, clean_environment, sign_and_verify
from .oci_attestations import attest_patch_evidence
from .remediation import summarize_grype_reports
from .scanner_inputs import bind_scanner_snapshot
from .scan_intelligence import pin_databases
from .scanner_actions import inventory, scan_sbom, scan_rootfs, scan_image_configuration, digest as evidence_digest
from .patch_inputs import consume_binding, default_binding_root, system_ca_bundle
from .patch_ownership import execution_lock, ExecutionAlreadyOwned
from .patch_publication import publication_error
from .diagnostics import build_diagnostic
from .patching import (
    PATCH_PHASES,
    archive_sha256, image_repository, certificate_cleanup_script, certificate_trust_script, compare_reports, copa_command, copa_native_report, grype_archive_source, grype_records, normalize_package_manager, package_ecosystem, package_manager_probe_script, patched_reference,
    redact, registry_host, repository_cleanup_script, repository_overlay_script,
    run_command, validate_image_archive, initial_patch_stages, advance_patch_stages,
)


class PatchCancelled(Exception):
    pass


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def maintenance_container_command(container: str, image: str, *, network: str | None) -> list[str]:
    # Docker may inherit the container entrypoint even after a commit with
    # ENTRYPOINT []. Clear it at startup and run the maintenance shell as CMD.
    network_args = ["--network", network] if network is not None else []
    return ["docker", "run", "-d", *network_args, "--name", container, "--entrypoint=",
            image, "sh", "-c", "while :; do sleep 60; done"]


def runtime_commit_command(container: str, destination: str, configuration: dict) -> list[str]:
    """Undo maintenance entrypoint overrides without executing image startup code."""
    command = ["docker", "commit"]
    for field in ("Entrypoint", "Cmd"):
        value = configuration.get(field)
        if value is not None and (not isinstance(value, list) or not all(isinstance(item, str) for item in value)):
            raise ValueError("Invalid source image runtime configuration")
        command.extend(["--change", f"{field.upper()} {json.dumps(value or [])}"])
    return [*command, container, destination]


def retained_manifest_metadata(run, reference: str) -> dict:
    """Read exact registry descriptors; missing/index metadata stays ineligible."""
    if not re.fullmatch(r".+@sha256:[0-9a-f]{64}", reference):
        return {}
    try:
        result = run(["docker", "manifest", "inspect", "--verbose", reference])
        manifest = json.loads(result.stdout)
        descriptor = manifest.get("Descriptor", {}) if isinstance(manifest, dict) else {}
        platform = descriptor.get("platform") or {}
        media = descriptor.get("mediaType")
        if descriptor.get("digest") != reference.rsplit("@", 1)[1] or media not in {
            "application/vnd.oci.image.manifest.v1+json",
            "application/vnd.docker.distribution.manifest.v2+json",
        }:
            return {}
        parts = [platform.get("os"), platform.get("architecture")]
        if not all(
            isinstance(value, str) and re.fullmatch(r"[a-z0-9_.-]+", value) for value in parts
        ):
            return {}
        variant = platform.get("variant")
        if variant:
            if not isinstance(variant, str) or not re.fullmatch(r"[a-z0-9_.-]+", variant):
                return {}
            parts.append(variant)
        return {"media_type": media, "platform": "/".join(parts)}
    except PatchCancelled:
        raise
    except Exception:
        return {}


def retained_scan_evidence(output: Path, artifact_digest: str) -> dict:
    """Receipt is complete only for verified full reports and their inventories."""
    receipt = {"status": "complete", "candidate_digest": "sha256:" + artifact_digest}
    databases = set()
    try:
        for label in ("before", "after"):
            report = output / f"grype-full-{label}.json"
            sbom = output / f"sbom-{label}.json"
            binding = json.loads(report.with_suffix(".binding").read_bytes())
            if (
                binding.get("only_fixed") is not False
                or evidence_digest(report.read_bytes()) != binding.get("scanner_report_digest")
                or evidence_digest(sbom.read_bytes()) != binding.get("sbom_digest")
                or not binding.get("scanner_database_digest")
            ):
                raise ValueError("Scanner evidence binding is incomplete")
            databases.add(binding["scanner_database_digest"])
            receipt[label] = {
                "sha256": binding["scanner_report_digest"],
                "sbom_digest": binding["sbom_digest"],
            }
        if len(databases) != 1:
            raise ValueError("Scanner databases differ between before and after")
        receipt["scanner_database_digest"] = databases.pop()
        return receipt
    except (ValueError, OSError, KeyError, TypeError):
        return {"status": "incomplete", "candidate_digest": "sha256:" + artifact_digest}


def main() -> int:
    if len(sys.argv) != 3:
        raise SystemExit("usage: python -m app.patch_worker CONFIG OUTPUT")
    output = Path(sys.argv[2])
    output.mkdir(parents=True, exist_ok=True)
    try:
        with execution_lock(output / "execution.lock"):
            # A job ID denotes one attempt. Never replay a terminal attempt,
            # including one whose caller lost the completion response.
            state_path = output / "patch-state.json"
            if state_path.exists():
                try:
                    previous = json.loads(state_path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    return 75
                if not isinstance(previous, dict):
                    return 75
                if previous.get("status") in {"complete", "completed", "failed", "cancelled"}:
                    return 0 if previous["status"] in {"complete", "completed"} else 2
            return execute()
    except ExecutionAlreadyOwned:
        # Never overwrite the live owner's state or publish a second result.
        return 75


def execute() -> int:
    if len(sys.argv) != 3:
        raise SystemExit("usage: python -m app.patch_worker CONFIG OUTPUT")
    config_path, output = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
    output.mkdir(parents=True, exist_ok=True)
    config = json.loads(config_path.read_text(encoding="utf-8"))
    signing_credentials = {name: os.environ.pop(name, "") for name in SECRET_ENV}
    secrets = tuple(filter(None, (
        os.getenv("CATS_PATCH_SOURCE_PASSWORD", ""), os.getenv("CATS_PATCH_DEST_PASSWORD", ""),
    )))
    log_path = output / "patch.log"
    stages = initial_patch_stages(config.get("output_mode", "download"))
    if not config.get("signing_enabled"):
        stages["signing_image"] = {"status": "skipped", "reason": "not_configured"}
    current_phase = "queued"
    command_context = {}

    def log(message: str) -> None:
        with log_path.open("a", encoding="utf-8") as stream:
            stream.write(redact(message, secrets) + "\n")

    def state(status: str, phase: str, **values) -> None:
        nonlocal stages, current_phase
        if phase in PATCH_PHASES:
            current_phase = phase
        stages = advance_patch_stages(stages, phase, status, config.get("output_mode", "download"))
        payload = {"status": status, "phase": phase, "stages": stages, "updated_at": now(), **values}
        if status == "failed":
            payload["failed_stage"] = phase
            payload["diagnostic"] = build_diagnostic(redact(values.get("error", "Patch failed"), secrets),
                component="patch", operation=phase, correlation_id=config.get("job_id"), status="failed",
                resource={"job_id": config.get("job_id")}, context={
                    "stage": phase, "worker_id": os.getenv("HOSTNAME", "patch-worker"),
                    "last_successful_stage": next((key for key, value in reversed(list(stages.items()))
                        if value.get("status") in {"success", "complete", "completed"}), None), **command_context})
            # State and result survive scratch cleanup and are ingested by HQ.
            result_path = output / "patch-result.json"
            result = dict(values.get("result") or {})
            if result_path.exists():
                try:
                    result = {**json.loads(result_path.read_text(encoding="utf-8")), **result}
                except (OSError, ValueError):
                    pass
            result.update(status="failed", diagnostic=payload["diagnostic"])
            result_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
        temp = output / "patch-state.json.tmp"
        temp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        temp.replace(output / "patch-state.json")
        # Keep a nonsensitive transition history for troubleshooting and UI
        # timelines. This contains phases and public image references only;
        # registry credentials are supplied exclusively through the process
        # environment and can never enter this file.
        with (output / "patch-events.jsonl").open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(payload, separators=(",", ":")) + "\n")

    workspace = Path(tempfile.mkdtemp(prefix="cats-patch-", dir=output))
    docker_config = workspace / "docker-config"
    docker_config.mkdir(mode=0o700)
    env = clean_environment(dict(os.environ))
    env["DOCKER_CONFIG"] = str(docker_config)
    # Administrative trust and repository settings are copied into this
    # isolated workspace only.  They are never written to durable job
    # metadata and are removed with the workspace in finally.
    trusted_bundle = workspace / "ca-bundle.pem"
    custom_bundle = workspace / "custom-ca.pem"
    repository_root = workspace / "repository-config"
    configured_certificates = config.get("trusted_ca_certificates") or []
    system_ca = system_ca_bundle()
    custom_ca = "\n".join(
        str(item.get("pem", "")) for item in configured_certificates
        if isinstance(item, dict) and str(item.get("pem", "")).strip()
    )
    trusted_bundle.write_text(system_ca.rstrip() + ("\n" + custom_ca.rstrip() if custom_ca else "") + "\n", encoding="utf-8")
    trusted_bundle.chmod(0o600)
    if custom_ca:
        custom_bundle.write_text(custom_ca.rstrip() + "\n", encoding="utf-8")
        custom_bundle.chmod(0o600)
    env["SSL_CERT_FILE"] = str(trusted_bundle)
    env["REQUESTS_CA_BUNDLE"] = str(trusted_bundle)
    # Grype is a Go binary and uses its explicit CA settings for registry and
    # database clients. It scans the patched image locally, but source pulls
    # and database operations still honor the same combined trust bundle.
    env["GRYPE_REGISTRY_CA_CERT"] = str(trusted_bundle)
    env["GRYPE_DB_CA_CERT"] = str(trusted_bundle)
    timeout = int(os.getenv("CATS_PATCH_COMMAND_TIMEOUT", "1800"))
    source_metadata = {}
    output_metadata = {}
    source_ref = ""
    patched_ref = ""
    created_images: list[str] = []
    created_containers: list[str] = []
    repository_manager = ""
    package_manager = ""
    package_ecosystem_name = ""
    policy_image_ref = ""
    trusted_image_ref = ""
    canonical_ref = ""
    ca_marker = f"cats-ca-{config.get('job_id', 'job')}"
    repository_marker = f"cats-repository-{config.get('job_id', 'job')}"
    repository_policy = {"mode": "default", "url": "", "verify_tls": True, "verify_packages": True}

    def cancel(_signum, _frame):
        raise PatchCancelled("Patch job was cancelled")

    signal.signal(signal.SIGTERM, cancel)
    signal.signal(signal.SIGINT, cancel)

    def check_cancelled():
        if (output / "cancel.requested").exists():
            raise PatchCancelled("Patch cancellation requested")

    scanner_binding = None
    execution_binding = None

    def run(command, **kwargs):
        check_cancelled()
        if command[0] in {"grype", "syft", "trivy", "dockle"}:
            raise RuntimeError("Scanners must use the shared offline action")
        if execution_binding is not None:
            kwargs["cwd"] = workspace
        command_timeout = kwargs.pop("timeout", timeout)
        command_context.clear()
        command_context.update(tool=Path(command[0]).name, timeout_seconds=command_timeout)
        try:
            result = run_command(command, env=env, log=log, timeout=command_timeout, checkpoint=check_cancelled, **kwargs)
        except Exception as exc:
            code = getattr(exc, "returncode", None)
            match = re.search(r"exited with code (-?\d+)", str(exc))
            command_context["exit_code"] = code if code is not None else int(match.group(1)) if match else None
            raise
        command_context.clear()
        return result

    def scan_image(reference: str, root: Path, label: str):
        """Both sides use one native image inventory, fixed/full reports and DB."""
        check_cancelled()
        provenance = None
        inspected = run(["docker", "image", "inspect", reference, "--format", "{{json .}}"])
        try:
            metadata = json.loads(inspected.stdout)
            provenance = {"imageID": metadata.get("Id"), "repoDigests": metadata.get("RepoDigests"),
                          "architecture": metadata.get("Architecture"), "os": metadata.get("Os"),
                          "variant": metadata.get("Variant"), "descriptor": metadata.get("Descriptor"),
                          "labels": (metadata.get("Config") or {}).get("Labels") or {}}
        except (ValueError, AttributeError):
            # Missing daemon descriptor metadata never invents registry identity.
            pass
        sbom_path = output / f"sbom-{label}.json"
        command_context.update(tool="syft", timeout_seconds=timeout)
        inventory(root, sbom_path, image=reference, provenance=provenance, timeout=timeout, check_cancelled=check_cancelled)
        command_context.clear()
        check_cancelled()
        if scanner_binding is not None:
            scanner_binding.verify()
        report_path = output / f"grype-{label}.json"
        command_context.update(tool="grype", timeout_seconds=timeout)
        report = scan_sbom(sbom_path, report_path, environment=env, timeout=timeout, check_cancelled=check_cancelled)
        command_context.clear()
        check_cancelled()
        full_status = "failed"
        full_path = output / f"grype-full-{label}.json"
        try:
            full_report = scan_sbom(sbom_path, full_path, environment=env, only_fixed=False,
                                    timeout=timeout, check_cancelled=check_cancelled)
            check_cancelled()
            summarize_grype_reports([full_report], lambda _: (False, None))
            full_status = "complete"
        except PatchCancelled:
            raise
        except Exception:
            full_path.unlink(missing_ok=True)
            full_path.with_suffix(".binding").unlink(missing_ok=True)
        if scanner_binding is not None:
            scanner_binding.verify()
        return report, full_status

    def extract_scan_root(reference: str, label: str) -> Path:
        """Use identical filesystem coverage on both sides without starting the image."""
        container = f"cats-{label}-{config['job_id']}"
        root = workspace / f"{label}-rootfs"
        root.mkdir()
        created_containers.append(container)
        run(["docker", "create", "--name", container, reference])
        run(["docker", "cp", f"{container}:/.", str(root)])
        run(["docker", "rm", "--force", container])
        created_containers.remove(container)
        return root

    def login_for(reference: str, username: str, password: str) -> None:
        if not username and not password:
            return
        if not username or not password:
            raise RuntimeError("Both registry username and password/token are required")
        registry = registry_host(reference)
        run(["docker", "login", registry, "--username", username, "--password-stdin"], stdin=password + "\n")

    try:
        execution_binding = consume_binding(config, default_binding_root())
        if execution_binding is not None:
            for key in list(env):
                if key.startswith(("GRYPE_", "SYFT_", "TRIVY_", "DOCKLE_")):
                    env.pop(key)
            (workspace / "scanner-config.yaml").write_text("{}\n", encoding="utf-8")
            env.update(HOME=str(workspace), XDG_CONFIG_HOME=str(workspace),
                       GRYPE_REGISTRY_CA_CERT=str(trusted_bundle), GRYPE_DB_CA_CERT=str(trusted_bundle),
                       GRYPE_CHECK_FOR_APP_UPDATE="false", SYFT_CHECK_FOR_APP_UPDATE="false",
                       GRYPE_DB_MAX_ALLOWED_BUILT_AGE=str(execution_binding.manifest["spec"].get("scanner_max_age_hours", 120)) + "h")
            if "trivy" in execution_binding.manifest.get("auxiliary_scanners", {}):
                shutil.copytree(execution_binding.root / "trivy", workspace / "trivy")
                env["TRIVY_CACHE_DIR"] = str(workspace / "trivy")
            env["CATS_PATCH_GRYPE_DB_SNAPSHOT"] = str(execution_binding.scanner_root)
            env["CATS_PATCH_GRYPE_DB_DIGEST"] = execution_binding.identity["scanner_database_digest"]
        elif not env.get("CATS_PATCH_GRYPE_DB_SNAPSHOT"):
            # Security-data refresh publishes generations behind an atomic
            # pointer. Match ordinary Scan's selection before binding this
            # attempt; the volume root may still contain an older image DB.
            for scanner, cache_key in (("GRYPE", "GRYPE_DB_CACHE_DIR"), ("TRIVY", "TRIVY_CACHE_DIR")):
                if env.get(cache_key):
                    env.setdefault("CATS_SCAN_" + scanner + "_SOURCE", env[cache_key])
            pin_databases(env, workspace)
        env.setdefault("CATS_PATCH_GRYPE_DB_SNAPSHOT", env.get("GRYPE_DB_CACHE_DIR", "/opt/catscan/grype-db"))
        scanner_binding = bind_scanner_snapshot(env, workspace)
        state("running", "acquiring_image")
        source_mode = config.get("source_mode")
        if source_mode == "oci":
            source_ref = str(config["source_image"])
            login_for(source_ref, os.getenv("CATS_PATCH_SOURCE_USERNAME", ""), os.getenv("CATS_PATCH_SOURCE_PASSWORD", ""))
            pulled = run(["docker", "pull", source_ref])
            digest = re.search(r"\bDigest:\s*(sha256:[0-9a-f]{64})\b", pulled.stdout or "", re.IGNORECASE)
            if digest:
                repository = source_ref.split("@", 1)[0]
                if repository.rfind(":") > repository.rfind("/"):
                    repository = repository.rsplit(":", 1)[0]
                source_ref = repository + "@" + digest.group(1).lower()
            source_metadata = retained_manifest_metadata(run, source_ref)
        elif source_mode == "upload":
            archive = Path(config["archive_path"])
            validate_image_archive(archive)
            loaded = run(["docker", "load", "--input", str(archive)])
            lines = (loaded.stdout or "").splitlines()
            source_ref = next((line.split(": ", 1)[1] for line in lines if line.startswith("Loaded image: ")), "")
            if not source_ref:
                image_id = next((line.split(": ", 1)[1] for line in lines if line.startswith("Loaded image ID: ")), "")
                if not image_id:
                    raise RuntimeError("Docker loaded the archive but returned no usable image reference")
                source_ref = f"cats-upload:{config['job_id']}"
                run(["docker", "tag", image_id, source_ref])
            created_images.append(source_ref)
        else:
            raise RuntimeError("Unknown patch source mode")

        # Detect the source image's package ecosystem without making this a
        # requirement for images that do not expose /etc/os-release.
        os_definitions = dict(OS_DEFINITIONS)
        configured_os = config.get("os_definitions") or {}
        if isinstance(configured_os, dict):
            os_definitions.update({str(key).lower(): value for key, value in configured_os.items() if isinstance(value, dict) and value.get("package_manager")})
        os_id = ""
        manager = ""
        values = {}
        package_probe_exit_code = "unknown"
        package_probe_stdout = ""
        capability_reason = "unsupported operating system or package manager"
        try:
            probe_command = ["docker", "run", "--rm", "--network", "none", "--entrypoint"]
            release = run([*probe_command, "cat", source_ref, "/etc/os-release"], timeout=60)
            for line in (release.stdout or "").splitlines():
                if "=" in line:
                    key, value = line.split("=", 1)
                    values[key.strip()] = value.strip().strip('"')
            os_id = values.get("ID", "").lower()
            if os_id not in os_definitions:
                os_id = next((candidate for candidate in values.get("ID_LIKE", "").lower().split() if candidate in os_definitions), "")
            probe = run([*probe_command, "sh", source_ref, "-c", package_manager_probe_script()], timeout=60)
            package_probe_exit_code = "0"
            package_probe_stdout = " ".join(line.strip() for line in (probe.stdout or "").splitlines() if line.strip())
            package_manager = next((line.strip().lower() for line in package_probe_stdout.split() if line.strip()), "")
            manager = normalize_package_manager(package_manager)
            package_ecosystem_name = package_ecosystem(package_manager)
            # Test doubles and some image loaders may not expose os-release;
            # retain the safe Alpine fallback used by the legacy workflow.
            if not manager and "alpine" in source_ref.lower():
                manager = "apk"
                package_manager = "apk"
                package_ecosystem_name = "apk"
            if not manager:
                capability_reason = f"No supported package-management command found for {values.get('ID') or 'unknown'} image"
            log(
                "Package capability detection: "
                f"detected_os={os_id or 'unknown'} "
                f"detected_os_version={values.get('VERSION_ID') or 'unknown'} "
                f"package_ecosystem={package_ecosystem_name or 'unknown'} "
                f"package_manager={package_manager or 'unknown'} "
                f"package_manager_strategy={manager or 'unknown'}"
            )
        except PatchCancelled:
            raise
        except Exception as exc:
            package_probe_exit_code = "1"
            capability_reason = f"Package capability detection failed for {os_id or 'unknown'} image: {redact(exc, secrets)}"
            log(f"Package capability detection failed: {redact(exc, secrets)}")
        unsupported_reason = capability_reason if not manager else ""
        # A Docker load may return only a synthetic reference while the image
        # is still being inspected. Keep the legacy test/loader fallback, but
        # real unsupported images are classified after the source report.
        if not manager and source_mode == "upload" and source_ref.startswith("uploaded:"):
            manager = "apk"
            package_manager = "apk"
            package_ecosystem_name = "apk"
        source_for_patch = source_ref
        log(
            "Patch target capability summary: "
            f"detected_os={os_id or 'unknown'} "
            f"detected_os_version={values.get('VERSION_ID') or 'unknown'} "
            f"package_ecosystem={package_ecosystem_name or 'unknown'} "
            f"package_manager={package_manager or 'unknown'} "
            f"package_probe_exit_code={package_probe_exit_code} "
            f"package_probe_stdout={package_probe_stdout or 'none'} "
            f"trust_strategy={'target-derived trust container' if manager else 'none'} "
            f"system_ca_bundle_present=true custom_ca_count={len(configured_certificates)}"
        )
        repo_file = None
        if manager and os_id:
            repository_policy = resolve_policy(os_id, config.get("repository_policies") or {})
            valid, reason = validate_policy(os_id, **repository_policy)
            if not valid:
                raise ValueError(reason)
            if repository_policy["mode"] == "custom" and any(char.isspace() for char in repository_policy["url"]):
                raise ValueError("Invalid repository URL")
            # Installing ca-certificates can itself fetch packages. Use the
            # selected mirror from the first request, with strict verification
            # until certificate installation has completed.
            bootstrap_policy = dict(repository_policy, verify_tls=True, verify_packages=True)
            repo_file = write_repository_config(bootstrap_policy, repository_root, os_id, manager)
        if manager and execution_binding and not repo_file:
            raise RuntimeError("Bound execution requires an explicit repository overlay before trust preparation")
        missing_mirror = manager and config.get("require_repository_policy") is True and not repo_file
        if missing_mirror:
            unsupported_reason = "No matching explicit package repository mirror is configured for the detected operating system"
        elif manager:
            runtime_inspect = run(["docker", "image", "inspect", source_ref, "--format", "{{json .Config}}"])
            runtime_configuration = json.loads(runtime_inspect.stdout)
            if not isinstance(runtime_configuration, dict):
                raise RuntimeError("Source image runtime configuration could not be retained")
            trusted_image_ref = f"cats-trust-{config['job_id']}:base"
            trust_container = f"cats-trust-{config['job_id']}"
            created_containers.append(trust_container)
            network = execution_binding.manifest["spec"]["network"] if execution_binding else None
            run(maintenance_container_command(trust_container, source_ref, network=network))
            if repo_file:
                repository_manager = manager
                run(["docker", "cp", str(repo_file), f"{trust_container}:/tmp/cats-repository"])
                run(["docker", "exec", trust_container, "sh", "-c", repository_overlay_script(
                    manager, marker=repository_marker
                )])
            run(["docker", "cp", str(trusted_bundle), f"{trust_container}:/tmp/cats-patch-ca-bundle.pem"])
            if custom_ca:
                run(["docker", "cp", str(custom_bundle), f"{trust_container}:/tmp/cats-custom-ca.pem"])
            run(["docker", "exec", trust_container, "sh", "-c", certificate_trust_script(manager, ca_marker)])
            if repo_file and repository_policy != bootstrap_policy:
                # Exceptions requested for Copa must never weaken CA bootstrap.
                run(["docker", "exec", trust_container, "sh", "-c", repository_cleanup_script(
                    manager, marker=repository_marker
                )])
                write_repository_config(repository_policy, repository_root, os_id, manager)
                run(["docker", "cp", str(repo_file), f"{trust_container}:/tmp/cats-repository"])
                run(["docker", "exec", trust_container, "sh", "-c", repository_overlay_script(
                    manager, repository_policy["verify_tls"], repository_policy["verify_packages"], repository_marker
                )])
            if repo_file:
                run(["docker", "exec", trust_container, "rm", "-f", "/tmp/cats-repository"])
            run(runtime_commit_command(trust_container, trusted_image_ref, runtime_configuration))
            run(["docker", "rm", "--force", trust_container])
            created_containers.remove(trust_container)
            created_images.append(trusted_image_ref)
            source_for_patch = trusted_image_ref
            if repo_file:
                policy_image_ref = trusted_image_ref
                log(f"Applied {os_id} {manager} repository policy in an isolated patch image.")
            log(f"Applied public trust and {len(configured_certificates)} centrally configured CA certificate(s) to a temporary {manager} patch image.")
        elif configured_certificates:
            log(f"Skipping target CA injection: {capability_reason}")
        if os_id and not manager:
            log(f"Skipping repository policy: {capability_reason}")

        patched_ref, patched_tag = patched_reference(source_ref)
        state("running", "scanning_source", source_image=source_ref)
        source_root = extract_scan_root(source_ref, "source")
        before_path = output / "grype-before.json"
        before, remediation_full_before = scan_image(source_ref, source_root, "before")
        inspect = run(["docker", "image", "inspect", source_ref, "--format", "{{.Architecture}}"])
        native_path = workspace / "copa-report.json"
        native = copa_native_report(before, (inspect.stdout or "amd64").strip(), package_ecosystem_name)
        native_path.write_text(json.dumps(native, indent=2), encoding="utf-8")
        if unsupported_reason and (not manager or config.get("require_repository_policy") is True):
            unsupported = {
                "status": "unsupported", "patch_status": "UNSUPPORTED", "source_image": source_ref,
                "patched_image": None, "output_mode": config.get("output_mode", "download"),
                "reason": unsupported_reason, "delivery_status": "not_requested",
                "vulnerabilities_before": len(grype_records(before)), "vulnerabilities_after": 0,
                "vulnerabilities_removed": 0, "vulnerabilities_remaining": 0,
                "vulnerability_results": [],
            }
            (output / "patch-result.json").write_text(json.dumps(unsupported, indent=2), encoding="utf-8")
            state("complete", "completed", result=unsupported, summary={"patch_status": "UNSUPPORTED", "reason": unsupported_reason})
            return 0

        state("running", "patching_image", source_image=source_ref)
        if native["updates"]:
            copa_source = execution_binding.stage_source(source_for_patch) if execution_binding is not None else source_for_patch
            command = copa_command(copa_source, native_path, patched_tag, os.getenv("CATS_COPA_TIMEOUT", "30m"))
            if execution_binding is not None:
                execution_binding.verify()
                command.extend(["--addr", execution_binding.buildkit_addr])
            run(command)
            if execution_binding is not None:
                execution_binding.verify()
                staged_output = copa_source.split("@", 1)[0] + ":" + patched_tag
                expected_output = image_repository(source_for_patch) + ":" + patched_tag
                run(["docker", "tag", staged_output, expected_output])
                created_images.append(staged_output)
            if policy_image_ref:
                # Copa tags output in the temporary image repository. Move it
                # to the user-facing patched reference, then remove the
                # temporary repository configuration before the post-scan.
                copa_output = f"{policy_image_ref.rsplit(':', 1)[0]}:{patched_tag}"
                clean_ref = f"cats-policy-{config['job_id']}:clean"
                clean_container = f"cats-policy-clean-{config['job_id']}"
                run(maintenance_container_command(clean_container, copa_output, network="none"))
                cleanup = repository_cleanup_script(
                    repository_manager, repository_policy["verify_tls"], repository_policy["verify_packages"], repository_marker
                )
                if trusted_image_ref:
                    cleanup += "; " + certificate_cleanup_script(manager, ca_marker)
                run(["docker", "exec", clean_container, "sh", "-c", cleanup])
                run(runtime_commit_command(clean_container, clean_ref, runtime_configuration))
                run(["docker", "rm", "--force", clean_container])
                run(["docker", "tag", clean_ref, patched_ref])
                created_images.extend([copa_output, clean_ref])
            elif trusted_image_ref:
                clean_ref = f"cats-trust-{config['job_id']}:clean"
                clean_container = f"cats-trust-clean-{config['job_id']}"
                copa_output = f"{trusted_image_ref.rsplit(':', 1)[0]}:{patched_tag}"
                run(maintenance_container_command(clean_container, copa_output, network="none"))
                run(["docker", "exec", clean_container, "sh", "-c", certificate_cleanup_script(manager, ca_marker)])
                run(runtime_commit_command(clean_container, clean_ref, runtime_configuration))
                run(["docker", "rm", "--force", clean_container])
                run(["docker", "tag", clean_ref, patched_ref])
                created_images.extend([copa_output, clean_ref])
        else:
            run(["docker", "tag", source_ref, patched_ref])
            log("No fixable operating-system package updates were reported; produced an unchanged output image.")
        created_images.append(patched_ref)

        state("running", "scanning_patched", patched_image=patched_ref)
        # Copa's configured Docker loader places its result in the Docker
        # daemon. Preserve a job-unique canonical tag, prove the downloadable
        # archive can be loaded by Docker, and verify the patched filesystem
        # without asking Grype to parse Docker's layer archive representation.
        canonical_ref = f"cats-canonical-{config['job_id']}:validated"
        run(["docker", "tag", patched_ref, canonical_ref])
        created_images.append(canonical_ref)
        patched_archive = output / "patched-image.tar"
        run(["docker", "save", "--output", str(patched_archive), canonical_ref])
        try:
            artifact_format = validate_image_archive(
                patched_archive, expected_format="docker", validate_layers=False,
            )
            run(["docker", "load", "--input", str(patched_archive)])
        except ValueError as exc:
            raise RuntimeError(f"Patched artifact materialization failure: {exc}") from exc
        verification_root = extract_scan_root(canonical_ref, "patched")
        after_path = output / "grype-after.json"
        after, remediation_full_scan = scan_image(canonical_ref, verification_root, "after")
        comparison = compare_reports(before, after)
        remediation_evidence = {}
        if config.get("remediation_evidence") is True:
            remediation_evidence["grype_full"] = remediation_full_scan
            remediation_evidence["grype_full_before"] = remediation_full_before
            shutil.copyfile(output / "sbom-after.json", output / "remediated-sbom.json")
            remediation_evidence["sbom"] = "complete"
            try:
                check_cancelled()
                scan_rootfs(verification_root, output / "trivy-after.json",
                            cache=Path(env.get("TRIVY_CACHE_DIR", "/opt/catscan/trivy-cache")), timeout=timeout,
                            check_cancelled=check_cancelled)
                check_cancelled()
                remediation_evidence["trivy"] = "complete"
            except PatchCancelled:
                raise
            except Exception:
                remediation_evidence["trivy"] = "failed"
            try:
                check_cancelled()
                scan_image_configuration(patched_archive, output / "dockle-after.json", tool="dockle", timeout=timeout,
                                         check_cancelled=check_cancelled)
                check_cancelled()
                remediation_evidence["dockle"] = "complete"
            except PatchCancelled:
                raise
            except Exception:
                remediation_evidence["dockle"] = "failed"
        if scanner_binding is not None:
            scanner_binding.verify()
        source_id = run(["docker", "image", "inspect", source_ref, "--format", "{{.Id}}"]).stdout.strip()
        patched_id = run(["docker", "image", "inspect", canonical_ref, "--format", "{{.Id}}"]).stdout.strip()
        image_changed = None if not (source_id.startswith("sha256:") and patched_id.startswith("sha256:")) else source_id != patched_id
        if native["updates"] and image_changed is False:
            comparison["patch_status"] = "FAILED"
            comparison["reason"] = "Copa completed without producing a changed output image"
        comparison["image_changed"] = image_changed

        state("running", "preparing_output", patched_image=patched_ref)
        output_mode = config.get("output_mode", "download")
        # Verification used the canonical image filesystem; this exact saved
        # archive has independently completed a Docker load round trip.
        artifact_available = patched_archive.is_file()
        artifact_digest = archive_sha256(patched_archive)
        delivery_error = None
        immutable_destination = None
        signature_status = "not_configured"
        signature_metadata = {}
        attestations = []
        if comparison.get("patch_status") == "FAILED":
            delivery_error = "Publishing was not attempted because Copa did not produce a changed image"
        elif output_mode == "download":
            pass
        elif output_mode == "push":
            destination = str(config.get("destination_image") or "").strip()
            if not destination:
                raise RuntimeError("Destination image URI is required for OCI push")
            state("running", "pushing_image", patched_image=patched_ref, destination_image=destination)
            destination_user = os.getenv("CATS_PATCH_DEST_USERNAME", "")
            destination_password = os.getenv("CATS_PATCH_DEST_PASSWORD", "")
            if config.get("reuse_source_credentials") and not destination_user and not destination_password:
                destination_user = os.getenv("CATS_PATCH_SOURCE_USERNAME", "")
                destination_password = os.getenv("CATS_PATCH_SOURCE_PASSWORD", "")
            try:
                login_for(destination, destination_user, destination_password)
                if execution_binding is not None:
                    execution_binding.verify()
                run(["docker", "tag", canonical_ref, destination])
                created_images.append(destination)
                push_result = run(["docker", "push", destination])
                digest_output = run(["docker", "image", "inspect", destination, "--format", "{{json .RepoDigests}}"])
                try:
                    repo_digests = json.loads(digest_output.stdout or "[]")
                except (TypeError, ValueError):
                    repo_digests = []
                destination_repository = destination.rsplit("@", 1)[0]
                last_slash = destination_repository.rfind("/")
                last_colon = destination_repository.rfind(":")
                if last_colon > last_slash:
                    destination_repository = destination_repository[:last_colon]
                # RepoDigests can include an older push; bind signing to this push.
                digest_match = re.search(r"\bdigest:\s*(sha256:[0-9a-f]{64})\b", push_result.stdout or "", re.IGNORECASE)
                if digest_match:
                    immutable_destination = f"{destination_repository}@{digest_match.group(1).lower()}"
                elif not config.get("signing_enabled") and isinstance(repo_digests, list):
                    immutable_destination = next((value for value in repo_digests if isinstance(value, str) and value.split("@", 1)[0] == destination_repository), None)
                output_metadata = retained_manifest_metadata(run, immutable_destination or "")
                if config.get("signing_enabled") is True:
                    state("running", "signing_image", immutable_destination=immutable_destination)
                    signature_status = "failed"
                    check_cancelled()
                    signed = sign_and_verify(immutable_destination, config, signing_credentials, env)
                    check_cancelled()
                    attestations = attest_patch_evidence(immutable_destination, before_path, after_path,
                                                         patched_archive, (config, signing_credentials), env)
                    signature_status = signed["signature_status"]
                    signature_metadata = signed["signature"]
            except PatchCancelled:
                raise
            except Exception as exc:
                delivery_error = publication_error(redact(exc, secrets), destination)
                log(f"OCI delivery failed after patch completed: {delivery_error}")
                result = {
                    "status": "failed",
                    "patch_status": comparison.get("patch_status", "FAILED"),
                    "source_image": source_ref,
                    "patched_image": patched_ref,
                    "destination_image": destination,
                    "output_mode": output_mode,
                    **comparison,
                    "artifact_available": artifact_available,
                    "artifact_format": artifact_format,
                    "artifact_sha256": artifact_digest,
                    "validated_source": "flattened-rootfs",
                    "artifact_validation": "docker-load",
                    "delivery_status": "failed",
                    "delivery_error": delivery_error,
                    "immutable_destination": immutable_destination,
                    "signature_status": signature_status,
                }
                (output / "patch-result.json").write_text(
                    json.dumps(result, indent=2), encoding="utf-8"
                )
                state("failed", current_phase, error=delivery_error, result=result)
                return 1
        else:
            raise RuntimeError("Unknown patch output mode")

        check_cancelled()
        result = {
            "status": "complete",
            "patch_status": comparison.get("patch_status", "FAILED"),
            "source_image": source_ref,
            "patched_image": patched_ref,
            "destination_image": config.get("destination_image") if output_mode == "push" else None,
            "output_mode": output_mode,
            **comparison,
            "artifact_available": artifact_available,
            "artifact_format": artifact_format,
            "artifact_sha256": artifact_digest,
            "validated_source": "flattened-rootfs",
            "artifact_validation": "docker-load",
            "scan_evidence": retained_scan_evidence(output, artifact_digest),
            "delivery_status": "failed"
            if delivery_error
            else ("delivered" if output_mode == "push" else "download"),
            "delivery_error": delivery_error,
            "immutable_destination": immutable_destination,
            "signature_status": signature_status,
            "signature": signature_metadata,
            "attestations": attestations,
            "scanner_input_digest": scanner_binding.digest if scanner_binding else None,
            "remediation_evidence": remediation_evidence,
            **output_metadata,
            **{"source_" + key: value for key, value in source_metadata.items()},
        }
        if execution_binding is not None:
            result["consumed_inputs"] = execution_binding.receipt(config, immutable_destination)
        (output / "patch-result.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
        state(
            "complete",
            "completed",
            summary={k: v for k, v in comparison.items() if not isinstance(v, list)},
            patched_image=patched_ref,
            destination_image=result["destination_image"],
        )
        return 0
    except PatchCancelled as exc:
        message = redact(exc, secrets)
        log(message)
        state("cancelled", "cancelled", error=None)
        return 2
    except Exception as exc:
        message = redact(exc, secrets)
        log(f"ERROR: {message}")
        state("failed", current_phase, error=message)
        return 1
    finally:
        signing_credentials.clear()
        for container in reversed(created_containers):
            try:
                run_command(
                    ["docker", "rm", "--force", container],
                    env={**os.environ, "DOCKER_CONFIG": str(docker_config)},
                    log=lambda _m: None,
                    timeout=60,
                )
            except Exception:
                pass
        if os.getenv("CATS_PATCH_CLEAN_IMAGES", "true").lower() in {"1", "true", "yes"}:
            for image in reversed(created_images):
                try:
                    run_command(
                        ["docker", "image", "rm", "--force", image],
                        env={**os.environ, "DOCKER_CONFIG": str(docker_config)},
                        log=lambda _m: None,
                        timeout=60,
                    )
                except Exception:
                    pass
        # Authentication material and intermediate reports are removed after
        # image cleanup so Docker never falls back to a user's global config.
        if execution_binding is not None:
            try:
                execution_binding.close()
            except Exception as exc:
                log(f"Bound BuildKit cleanup requires attention: {exc}")
        shutil.rmtree(docker_config, ignore_errors=True)
        shutil.rmtree(workspace, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
