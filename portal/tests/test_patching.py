from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import runpy
import sys
import tarfile
from pathlib import Path

import pytest

from app import main as portal_main, patch_service, patch_worker
from app.main import _patch_worker_values
from app.patching import (
    PATCH_PHASES, advance_patch_stages, initial_patch_stages,
    certificate_cleanup_script, certificate_trust_script, compare_reports, copa_command, copa_native_report, grype_archive_source, normalize_package_manager, package_ecosystem, package_manager_probe_script, patched_reference,
    redact, registry_host, repository_cleanup_script, repository_overlay_script,
    run_command, safe_job_config, validate_image_archive,
)


def test_patch_stage_state_preserves_successes_failures_and_not_reached():
    stages = initial_patch_stages("download")
    stages = advance_patch_stages(stages, "acquiring_image", "running", "download")
    stages = advance_patch_stages(stages, "scanning_source", "running", "download")
    stages = advance_patch_stages(stages, "patching_image", "running", "download")
    stages = advance_patch_stages(stages, "scanning_patched", "running", "download")
    stages = advance_patch_stages(stages, "scanning_patched", "failed", "download")
    assert [stages[phase]["status"] for phase in PATCH_PHASES[:4]] == ["success"] * 4
    assert stages["scanning_patched"]["status"] == "failed"
    assert stages["preparing_output"] == {"status": "skipped", "reason": "not_reached"}
    assert stages["pushing_image"]["status"] == "skipped"
    assert stages["completed"] == {"status": "skipped", "reason": "not_reached"}


def test_patch_stage_state_marks_download_push_skipped_and_push_mode_success():
    download = initial_patch_stages("download")
    assert download["pushing_image"] == {"status": "skipped", "reason": "not_applicable"}
    push = initial_patch_stages("push")
    push = advance_patch_stages(push, "pushing_image", "running", "push")
    push = advance_patch_stages(push, "completed", "complete", "push")
    assert push["pushing_image"]["status"] == "success"
    assert push["completed"]["status"] == "success"


@pytest.mark.parametrize("failed_phase", PATCH_PHASES[1:-1])
def test_each_terminal_failure_preserves_prior_and_marks_later_not_reached(failed_phase: str):
    mode = "push" if failed_phase in {"pushing_image", "signing_image"} else "download"
    stages = initial_patch_stages(mode)
    for phase in PATCH_PHASES[1:PATCH_PHASES.index(failed_phase) + 1]:
        stages = advance_patch_stages(stages, phase, "running", mode)
    stages = advance_patch_stages(stages, failed_phase, "failed", mode)
    index = PATCH_PHASES.index(failed_phase)
    assert all(stages[phase]["status"] == "success" for phase in PATCH_PHASES[:index])
    assert stages[failed_phase]["status"] == "failed"
    for phase in PATCH_PHASES[index + 1:]:
        expected_reason = "not_applicable" if mode == "download" and phase in {"pushing_image", "signing_image"} else "not_reached"
        assert stages[phase] == {"status": "skipped", "reason": expected_reason}


def grype_report(ids: list[tuple[str, str, list[str]]]) -> dict:
    return {
        "distro": {"name": "alpine", "version": "3.20"},
        "matches": [{
            "vulnerability": {"id": cve, "severity": "High", "fix": {"versions": fixes}},
            "artifact": {"name": package, "version": "1.0", "type": "apk"},
        } for cve, package, fixes in ids],
    }


def make_image_tar(path: Path, *, oci: bool = False, layers: tuple[bytes, ...] = ()) -> None:
    with tarfile.open(path, "w") as bundle:
        if oci:
            manifest_blob = b'{"schemaVersion":2,"config":{},"layers":[]}'
            digest = hashlib.sha256(manifest_blob).hexdigest()
            files = {
                "oci-layout": b'{"imageLayoutVersion":"1.0.0"}',
                "index.json": json.dumps({"schemaVersion": 2, "manifests": [{"digest": f"sha256:{digest}"}]}).encode(),
                f"blobs/sha256/{digest}": manifest_blob,
            }
        elif layers:
            blobs = {f"blobs/sha256/{hashlib.sha256(data).hexdigest()}": data for data in layers}
            manifest = [{"Config": "config.json", "RepoTags": ["test:latest"], "Layers": list(blobs)}]
            files = {"config.json": b"{}", "manifest.json": json.dumps(manifest).encode(), **blobs}
        else:
            files = {
                "manifest.json": b'[{"Config":"config.json","RepoTags":["test:latest"],"Layers":["layer/layer.tar"]}]',
                "config.json": b"{}", "layer/layer.tar": _empty_layer_tar(),
            }
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            bundle.addfile(info, io.BytesIO(data))


def _empty_layer_tar() -> bytes:
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w"):
        pass
    return output.getvalue()


def test_docker_save_accepts_mixed_gzip_and_plain_layers(tmp_path: Path):
    image = tmp_path / "docker.tar"
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as layer:
        payload = b"a" * (2 * 1024 * 1024)
        info = tarfile.TarInfo("opt/fixture")
        info.size = len(payload)
        layer.addfile(info, io.BytesIO(payload))
    make_image_tar(image, layers=(gzip.compress(raw.getvalue()), _empty_layer_tar()))
    assert validate_image_archive(image) == "docker"


@pytest.mark.parametrize("compressed", [True, False])
def test_docker_layer_probe_bounds_extended_headers(tmp_path: Path, compressed: bool):
    image = tmp_path / "docker.tar"
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as layer:
        info = tarfile.TarInfo("opt/fixture")
        info.pax_headers = {"comment": "a" * (2 * 1024 * 1024)}
        layer.addfile(info)
    data = raw.getvalue()
    make_image_tar(image, layers=(gzip.compress(data) if compressed else data,))
    with pytest.raises(ValueError, match="layer is not a valid tar"):
        validate_image_archive(image)


@pytest.mark.parametrize("broken", [
    b"not a tar", gzip.compress(b"not a tar"), gzip.compress(_empty_layer_tar())[:-4],
    b"\x1f\x8b\x08\x00" + b"\x00" * 6 + b"\xff" * 16,
])
def test_docker_save_rejects_invalid_or_truncated_layer(tmp_path: Path, broken: bytes):
    image = tmp_path / "docker.tar"
    make_image_tar(image, layers=(_empty_layer_tar(), broken))
    with pytest.raises(ValueError, match="layer is not a valid tar"):
        validate_image_archive(image)


def test_archive_validation_registry_and_safe_metadata(tmp_path: Path):
    docker_tar = tmp_path / "image.tar"
    make_image_tar(docker_tar)
    assert validate_image_archive(docker_tar) == "docker"
    oci_tar = tmp_path / "oci.tar"
    make_image_tar(oci_tar, oci=True)
    assert validate_image_archive(oci_tar) == "oci"
    assert grype_archive_source(docker_tar, "docker").startswith("docker-archive:")
    with pytest.raises(ValueError, match="Expected a docker"):
        validate_image_archive(oci_tar, expected_format="docker")
    bad = tmp_path / "bad.tar"
    make_image_tar(bad)
    with tarfile.open(bad, "w"):
        pass
    with pytest.raises(ValueError, match="not a Docker or OCI"):
        validate_image_archive(bad)
    assert registry_host("nginx:1.27") == "docker.io"
    assert registry_host("registry.example:5000/team/api:1") == "registry.example:5000"
    safe = safe_job_config({"source_image": "nginx:1.27", "registry_password": "secret", "api_token": "token"})
    assert safe == {"source_image": "nginx:1.27"}


def test_grype_native_copa_and_before_after_comparison(tmp_path: Path):
    before = grype_report([("CVE-1", "openssl", ["2.0"]), ("CVE-2", "busybox", ["1.1"]), ("CVE-3", "libc", [])])
    after = grype_report([("CVE-2", "busybox", ["1.1"]), ("CVE-3", "libc", [])])
    native = copa_native_report(before, "amd64")
    assert native["apiVersion"] == "v1alpha1"
    assert [item["vulnerabilityID"] for item in native["updates"]] == ["CVE-1", "CVE-2"]
    report = tmp_path / "copa.json"
    command = copa_command("docker.io/library/alpine:3.20", report, "3.20-cats-patched")
    assert command == [
        "copa", "patch", "--image", "docker.io/library/alpine:3.20",
        "--report", str(report), "--scanner", "native", "--tag", "3.20-cats-patched",
        "--loader", "docker", "--timeout", "30m",
    ]
    comparison = compare_reports(before, after)
    assert comparison["vulnerabilities_before"] == 3
    assert comparison["vulnerabilities_after"] == 2
    assert comparison["vulnerabilities_removed"] == 1
    assert comparison["vulnerabilities_remaining"] == 2
    assert comparison["could_not_be_patched"] == 1
    assert comparison["removed"][0]["id"] == "CVE-1"


def test_worker_status_identifier_is_not_forwarded_as_duplicate_job_argument():
    values, result = _patch_worker_values({
        "job_id": "job-123",
        "status": "complete",
        "phase": "completed",
        "result": {"vulnerabilities_before": 2},
    })
    assert values == {"status": "complete", "phase": "completed"}
    assert result == {"vulnerabilities_before": 2}


def test_reference_and_secret_redaction():
    ref, tag = patched_reference("registry.example/team/api:2.1")
    assert ref == "registry.example/team/api:2.1-cats-patched"
    assert tag == "2.1-cats-patched"
    message = redact("password=hunter2 Authorization: bearer-token", ("hunter2", "bearer-token"))
    assert "hunter2" not in message and "bearer-token" not in message


def test_repository_policy_scripts_are_manager_specific_and_restore_originals():
    apt = repository_overlay_script("apt")
    assert "/etc/apt/sources.list" in apt and "cats-original-apt" in apt
    assert "/etc/yum.repos.d" in repository_overlay_script("dnf")
    assert "/etc/apk/repositories" in repository_overlay_script("apk")
    cleanup = repository_cleanup_script("apt")
    assert "rm -f /etc/apt/sources.list" in cleanup
    assert "cats-original-apt" in cleanup
    with pytest.raises(ValueError):
        repository_overlay_script("unknown")


@pytest.mark.parametrize(("tls", "packages", "tls_flag", "package_flag"), [
    (True, True, False, False), (True, False, False, True),
    (False, True, True, False), (False, False, True, True),
])
def test_repository_controls_are_scoped_per_manager(tls, packages, tls_flag, package_flag):
    apt = repository_overlay_script("apt", tls, packages, "job-a")
    apk = repository_overlay_script("apk", tls, packages, "job-a")
    assert ("Verify-Peer" in apt) is (not tls)
    assert ("[trusted=yes]" in apt) is False  # package exception is encoded in the deb file
    assert ("--no-check-certificate" in apk) is tls_flag
    assert ("--allow-untrusted" in apk) is package_flag
    assert "/etc/job-a-original-apt" in apt
    assert "/etc/job-a-original-apk" in apk
    assert "/tmp/job-a-apk-path" in repository_cleanup_script("apk", tls, packages, "job-a")


def test_ca_cleanup_is_collision_safe_and_preserves_source_artifacts():
    script = certificate_trust_script("apt", "job-a")
    cleanup = certificate_cleanup_script("apt", "job-a")
    assert "original-anchor" in script and "no-anchor" in script
    assert "original-bundle" in script and "merged-bundle" in cleanup
    assert "/tmp/job-a-state" in cleanup
    assert certificate_cleanup_script("apt", "job-b") != cleanup


def test_trusted_ca_scripts_cover_supported_target_families():
    apk = certificate_trust_script("apk")
    apt = certificate_trust_script("apt")
    dnf = certificate_trust_script("dnf")
    assert "update-ca-certificates" in apk
    assert "/usr/local/share/ca-certificates" in apt
    assert "update-ca-trust" in dnf
    assert "/tmp/cats-patch-ca-bundle.pem" in apk
    assert "/tmp/cats-custom-ca.pem" in apk
    assert apk.index("/etc/ssl/certs/ca-certificates.crt") < apk.index("apk add --no-cache ca-certificates")
    assert apt.index("/etc/ssl/certs/ca-certificates.crt") < apt.index("apt-get update")
    assert dnf.index("/etc/pki/tls/certs/ca-bundle.crt") < dnf.index("microdnf install")
    for script in (apk, apt, dnf):
        assert "--no-check-certificate" not in script
        assert "http://" not in script
    assert "cats-trusted-ca.crt" in certificate_cleanup_script("apk")
    assert "cats-trusted-ca.crt" in certificate_cleanup_script("dnf")
    assert "/tmp/cats-patch-ca-bundle.pem" in certificate_cleanup_script("apk")
    assert "/tmp/cats-patch-ca-bundle.pem" in certificate_cleanup_script("dnf")


def test_trusted_ca_bootstrap_keeps_tls_verification_for_private_mirrors():
    """The temporary derivative must seed trust before package-manager I/O."""
    for manager, first_network_operation in (("apk", "apk add"), ("apt", "apt-get update"), ("dnf", "microdnf install")):
        script = certificate_trust_script(manager)
        assert script.index("cp /tmp/cats-patch-ca-bundle.pem") < script.index(first_network_operation)
        assert "ca-certificates" in script
        assert "insecure" not in script.lower()


def test_tls_error_is_prioritized_over_downstream_package_resolution(monkeypatch):
    monkeypatch.setattr("app.patching.shutil.which", lambda *_args, **_kwargs: "/usr/bin/copa")
    completed = __import__("subprocess").CompletedProcess(
        ["copa"], 1, "", "TLS: server certificate not trusted\nca-certificates (no such package)"
    )
    monkeypatch.setattr("app.patching.subprocess.run", lambda *_args, **_kwargs: completed)
    with pytest.raises(RuntimeError, match="Repository TLS trust failure") as failure:
        run_command(["copa"], env={"PATH": "/usr/bin"}, log=lambda _message: None, timeout=1)
    assert failure.value.tool == "copa"
    assert failure.value.exit_code == 1
    assert failure.value.timeout_seconds == 1


def test_package_manager_probe_stops_after_first_supported_command():
    probe = package_manager_probe_script()
    assert "exit 0" in probe and "exit 1" in probe
    assert normalize_package_manager("apt-get") == "apt"
    assert normalize_package_manager("microdnf") == "dnf"
    assert normalize_package_manager("yum") == "dnf"
    assert package_ecosystem("apt-get") == "deb"
    assert package_ecosystem("apk") == "apk"
    assert package_ecosystem("dnf") == "rpm"


def test_copa_native_report_filters_non_os_packages_for_detected_ecosystem():
    report = {
        "distro": {"name": "debian", "version": "12"},
        "matches": [
            {"vulnerability": {"id": "CVE-DEB", "fix": {"versions": ["2"]}}, "artifact": {"name": "openssl", "version": "1", "type": "deb"}},
            {"vulnerability": {"id": "CVE-GO", "fix": {"versions": ["2"]}}, "artifact": {"name": "golang.org/x/sys", "version": "1", "type": "go-module"}},
        ],
    }
    assert [item["name"] for item in copa_native_report(report, ecosystem="deb")["updates"]] == ["openssl"]


def test_compare_reports_classifies_patch_outcomes():
    before = grype_report([("CVE-1", "openssl", ["2.0"])])
    assert compare_reports(before, grype_report([]))["patch_status"] == "PATCHED"
    assert compare_reports(grype_report([]), grype_report([]))["patch_status"] == "NO_APPLICABLE_FIXES"


def test_unsupported_target_with_trusted_ca_reports_explicit_capability_error(monkeypatch, tmp_path: Path):
    config = {
        "job_id": "job-unsupported", "source_mode": "oci", "source_image": "registry.example/ubuntu:latest",
        "output_mode": "download", "trusted_ca_certificates": [{"pem": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"}],
    }
    code, output, state, _ = run_worker(monkeypatch, tmp_path, config, grype_report([]), grype_report([]), source_credentials=("", ""))
    result = json.loads((output / "patch-result.json").read_text(encoding="utf-8"))
    assert code == 0 and state["status"] == "complete"
    assert result["status"] == "unsupported"
    assert "No supported package-management command" in result["reason"]


def run_worker(
    monkeypatch, tmp_path: Path, config: dict, before: dict, after: dict,
    fail_on: str = "", source_credentials: tuple[str, str] = ("source-user", "super-secret"),
    destination_credentials: tuple[str, str] = ("destination-user", "destination-secret"),
    corrupt_archive: bool = False, push_digest: str = "", cancel_after: str = "",
    runtime_configuration: dict | None = None,
):
    if runtime_configuration is None:
        runtime_configuration = {"Entrypoint": ["/application/start"], "Cmd": ["serve"]}
    output = tmp_path / "output"
    config_path = tmp_path / "job-config.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")
    calls: list[tuple[list[str], str | None]] = []

    def fake_run(command, *, env, log, timeout, stdin=None, stdout_path=None, checkpoint=None, cwd=None):
        calls.append((list(command), stdin))
        if cancel_after and command[0] == cancel_after:
            (output / "cancel.requested").touch()
        if fail_on and (command[0] == fail_on or fail_on in " ".join(command)):
            raise RuntimeError(f"{fail_on} failed with password=super-secret")
        stdout = ""
        if command[:2] == ["docker", "load"]:
            stdout = "Loaded image: uploaded:test\n"
        elif command[:2] == ["docker", "push"] and push_digest:
            stdout = f"patched: digest: {push_digest} size: 1234\n"
        elif command[:3] == ["docker", "image", "inspect"]:
            stdout = json.dumps(runtime_configuration) if "{{json .Config}}" in command else "amd64\n"
        elif command[:3] == ["docker", "run", "--rm"] and "cat" in command and "/etc/os-release" in command and any("alpine" in part for part in command):
            stdout = "ID=alpine\nVERSION_ID=3.20\n"
        elif command[:3] == ["docker", "run", "--rm"] and any("for tool" in part for part in command) and any("alpine" in part for part in command):
            stdout = "apk\n"
        elif command[0] == "grype" and stdout_path:
            report = before if "before" in stdout_path.name else after
            stdout_path.write_text(json.dumps(report), encoding="utf-8")
        elif command[0] == "syft" and stdout_path:
            stdout_path.write_text('{"artifacts":[]}', encoding="utf-8")
        elif command[0] in {"trivy", "dockle"} and "--output" in command:
            Path(command[command.index("--output") + 1]).write_text("{}", encoding="utf-8")
        elif command[:2] == ["docker", "save"]:
            archive_path = Path(command[command.index("--output") + 1])
            archive_path.write_bytes(b"not an image archive") if corrupt_archive else make_image_tar(archive_path)
        return __import__("subprocess").CompletedProcess(command, 0, stdout, "")

    monkeypatch.setattr(patch_worker, "run_command", fake_run)
    # Acquisition/build commands remain in the broker; native scanners now run
    # through the shared isolated action. Fake only that tool boundary here.
    from app import scanner_actions
    database = tmp_path / "default-scanner-db"
    database.mkdir(exist_ok=True)
    (database / "vulnerability.db").write_bytes(b"retained test database")
    monkeypatch.setenv("GRYPE_DB_CACHE_DIR", str(database))
    trivy_cache = tmp_path / "trivy-cache"
    (trivy_cache / "db").mkdir(parents=True, exist_ok=True)
    (trivy_cache / "db" / "trivy.db").write_bytes(b"retained test database")
    monkeypatch.setenv("TRIVY_CACHE_DIR", str(trivy_cache))
    scan_count = 0
    def offline(tool, arguments, cwd, **options):
        nonlocal scan_count
        if tool == "grype":
            label = "before" if scan_count < 2 else "after"
            scan_count += 1
            path = Path(cwd) / f"{label}.json"
            fake_run([tool, *arguments], env=options.get("environment", {}), log=lambda _: None,
                     timeout=10, stdout_path=path)
            if fail_on == f"grype-{label}":
                raise RuntimeError(f"{fail_on} failed with password=super-secret")
            raw = path.read_text()
        elif tool == "syft":
            path = Path(cwd) / "inventory-output.json"
            fake_run([tool, *arguments], env=options.get("environment", {}), log=lambda _: None,
                     timeout=10, stdout_path=path)
            raw = path.read_text()
        else:
            fake_run([tool, *arguments], env=options.get("environment", {}), log=lambda _: None, timeout=10)
            raw = "{}"
        return {"stdout": raw, "version": "test-scanner"}
    monkeypatch.setattr(scanner_actions, "offline_runner", offline)
    monkeypatch.setattr(sys, "argv", ["patch_worker", str(config_path), str(output)])
    monkeypatch.setenv("CATS_PATCH_SOURCE_USERNAME", source_credentials[0])
    monkeypatch.setenv("CATS_PATCH_SOURCE_PASSWORD", source_credentials[1])
    monkeypatch.setenv("CATS_PATCH_DEST_USERNAME", destination_credentials[0])
    monkeypatch.setenv("CATS_PATCH_DEST_PASSWORD", destination_credentials[1])
    code = patch_worker.main()
    state = json.loads((output / "patch-state.json").read_text(encoding="utf-8"))
    return code, output, state, calls


def test_public_oci_to_download_worker_flow(monkeypatch, tmp_path: Path):
    config = {"job_id": "job1", "source_mode": "oci", "source_image": "docker.io/library/alpine:3.20", "output_mode": "download"}
    before = grype_report([("CVE-1", "openssl", ["2.0"]), ("CVE-2", "busybox", ["1.1"])])
    after = grype_report([("CVE-2", "busybox", ["1.1"])])
    code, output, state, calls = run_worker(
        monkeypatch, tmp_path, config, before, after, source_credentials=("", ""),
    )
    assert code == 0 and state["status"] == "complete" and state["phase"] == "completed"
    assert state["stages"]["queued"]["status"] == "success"
    assert state["stages"]["patching_image"]["status"] == "success"
    assert state["stages"]["pushing_image"] == {"status": "skipped", "reason": "not_applicable"}
    assert state["stages"]["completed"]["status"] == "success"
    assert validate_image_archive(output / "patched-image.tar", expected_format="docker") == "docker"
    result = json.loads((output / "patch-result.json").read_text(encoding="utf-8"))
    assert result["vulnerabilities_before"] == 2 and result["vulnerabilities_removed"] == 1
    assert any(command[:2] == ["docker", "pull"] for command, _ in calls)
    assert not any(command[:2] == ["docker", "login"] for command, _ in calls)
    grype_calls = [command for command, _ in calls if command and command[0] == "grype"]
    assert len(grype_calls) == 4  # Fixed selection and full evidence on each side.
    assert sum("--only-fixed" in command for command in grype_calls) == 2
    assert all("sbom:/source/inventory.json" in command for command in grype_calls)
    assert not any(runtime in grype_calls[1][1] for runtime in ("docker-archive:", "docker:", "podman:", "containerd:", "registry:"))
    assert any(command[:2] == ["docker", "load"] and "patched-image.tar" in " ".join(command) for command, _ in calls)
    assert result["validated_source"] == "flattened-rootfs"
    assert result["artifact_validation"] == "docker-load"
    assert any(command[0] == "copa" and "--scanner" in command for command, _ in calls)
    phases = [json.loads(line)["phase"] for line in (output / "patch-events.jsonl").read_text(encoding="utf-8").splitlines()]
    assert phases == [
        "acquiring_image", "scanning_source", "patching_image",
        "scanning_patched", "preparing_output", "completed",
    ]
    trust_copies = [command for command, _ in calls if command[:2] == ["docker", "cp"]]
    assert any("cats-patch-ca-bundle.pem" in " ".join(command) for command in trust_copies)
    assert not any("cats-custom-ca.pem" in " ".join(command) for command in trust_copies)


@pytest.mark.parametrize("policies", [{}, {"alpine": {"mode": "default"}}])
def test_remediation_worker_uses_image_defined_default_repositories(monkeypatch, tmp_path: Path, policies):
    config = {"job_id": "job-default-repositories", "source_mode": "oci",
              "source_image": "registry.internal/library/alpine:3.20", "output_mode": "download",
              "remediation_evidence": True, "require_repository_policy": False,
              "repository_policies": policies}
    code, output, _state, calls = run_worker(monkeypatch, tmp_path, config,
        grype_report([("CVE-1", "openssl", ["2.0"])]), grype_report([]), source_credentials=("", ""))
    assert code == 0
    assert any(command and command[0] == "copa" for command, _ in calls)
    assert not any("cats-repository" in " ".join(command) for command, _ in calls)


@pytest.mark.parametrize("policies", [{}, {"alpine": {"mode": "custom", "url": "https://mirror.internal/alpine"}}])
def test_cmd_only_source_never_inherits_maintenance_entrypoint(monkeypatch, tmp_path, policies):
    config = {"job_id": "cmd-only", "source_mode": "oci", "source_image": "alpine:3.20",
              "output_mode": "download", "repository_policies": policies}
    code, _, _, calls = run_worker(monkeypatch, tmp_path, config,
        grype_report([("CVE-1", "openssl", ["2"])]), grype_report([]), runtime_configuration={"Cmd": ["/bin/sh"]})
    assert code == 0
    containers = [command for command, _ in calls if command[:3] == ["docker", "run", "-d"]]
    commits = [command for command, _ in calls if command[:2] == ["docker", "commit"]]
    assert len(containers) == len(commits) == 2
    for start, commit in zip(containers, commits):
        # An empty ENTRYPOINT change alone lets Docker inherit "sh" from
        # the running container, which would try to parse /bin/sh as a script.
        shell = start.index("--entrypoint=") + 2
        assert start[shell:shell + 2] == ["sh", "-c"]
        assert commit[-2] == start[start.index("--name") + 1]
        assert commit[2:6] == ["--change", "ENTRYPOINT []", "--change", 'CMD ["/bin/sh"]']
    assert containers[-1][containers[-1].index("--network") + 1] == "none"


def test_remediation_worker_refuses_missing_os_mirror_without_public_fallback(monkeypatch, tmp_path: Path):
    config = {"job_id": "job-mirror-required", "source_mode": "oci",
              "source_image": "registry.internal/library/alpine:3.20", "output_mode": "download",
              "remediation_evidence": True, "require_repository_policy": True,
              "repository_policies": {"debian": {"mode": "custom", "url": "https://mirror.internal/debian"}}}
    code, output, _state, calls = run_worker(monkeypatch, tmp_path, config, grype_report([]), grype_report([]),
                                             source_credentials=("", ""))
    assert code == 0
    result = json.loads((output / "patch-result.json").read_text(encoding="utf-8"))
    assert result["patch_status"] == "UNSUPPORTED"
    assert "explicit package repository mirror" in result["reason"]
    assert not any(command and command[0] == "copa" for command, _ in calls)
    probes = [command for command, _ in calls if command[:2] == ["docker", "run"]]
    assert len(probes) == 2
    assert all(command[command.index("--network") + 1] == "none" for command in probes)
    assert not any(command[:2] == ["docker", "exec"] for command, _ in calls)


@pytest.mark.parametrize("url", ["", "file:///tmp/list", "https://internal/\nhttps://other/"])
def test_invalid_custom_repository_never_falls_back_to_default(monkeypatch, tmp_path, url):
    config = {"job_id": "invalid-mirror", "source_mode": "oci", "source_image": "alpine:3.20",
              "output_mode": "download", "repository_policies": {"alpine": {"mode": "custom", "url": url}}}
    code, _, _, calls = run_worker(monkeypatch, tmp_path, config, grype_report([]), grype_report([]))
    assert code == 1
    assert not any(command[:3] == ["docker", "run", "-d"] or command[0] == "copa" for command, _ in calls)


def test_failed_repository_overlay_stops_before_ca_installation(monkeypatch, tmp_path):
    config = {"job_id": "overlay-failed", "source_mode": "oci", "source_image": "alpine:3.20",
              "output_mode": "download", "repository_policies": {"alpine": {
                  "mode": "custom", "url": "https://mirror.internal/alpine"}}}
    code, _, _, calls = run_worker(monkeypatch, tmp_path, config, grype_report([]), grype_report([]),
                                   fail_on="cp /tmp/cats-repository /etc/apk/repositories")
    assert code == 1
    assert any("original-apk" in " ".join(command) for command, _ in calls)
    assert not any("apk add" in " ".join(command) or command[0] == "copa" for command, _ in calls)
    assert any(command[:3] == ["docker", "rm", "--force"] for command, _ in calls)


def test_remediation_worker_creates_fresh_full_grype_report(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(patch_worker.shutil, "which", lambda name: f"/usr/bin/{name}" if name in {"syft", "trivy", "dockle"} else None)
    config = {"job_id": "job-remediation-evidence", "source_mode": "oci",
              "source_image": "registry.internal/library/alpine:3.20", "output_mode": "download",
              "remediation_evidence": True, "require_repository_policy": True,
              "repository_policies": {"alpine": {"mode": "custom", "url": "https://mirror.internal/alpine"}}}
    code, output, _state, calls = run_worker(monkeypatch, tmp_path, config,
        grype_report([("CVE-1", "openssl", ["2.0"])]), grype_report([]), source_credentials=("", ""))
    assert code == 0
    result = json.loads((output / "patch-result.json").read_text(encoding="utf-8"))
    assert result["remediation_evidence"]["grype_full"] == "complete"
    assert all(result["remediation_evidence"][name] == "complete" for name in ("sbom", "trivy", "dockle"))
    assert (output / "grype-full-after.json").is_file()
    trivy = next(command for command, _ in calls if command[0] == "trivy")
    assert "rootfs" in trivy
    assert trivy[-1] == "/inputs/target"
    assert any(command[0] == "grype" and "--only-fixed" not in command for command, _ in calls)


def test_private_ca_and_internal_mirror_reach_target_before_copa(monkeypatch, tmp_path: Path):
    config = {
        "job_id": "job-private-ca", "source_mode": "oci",
        "source_image": "docker.io/library/alpine:3.20", "output_mode": "download",
        "trusted_ca_certificates": [{"pem": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"}],
        "repository_policies": {"alpine": {"mode": "custom", "url": "https://mirror.example.invalid/alpine/v3.20/main"}},
    }
    code, output, state, calls = run_worker(
        monkeypatch, tmp_path, config, grype_report([("CVE-1", "openssl", ["2"])]) , grype_report([]), source_credentials=("", ""),
    )
    assert code == 0 and state["status"] == "complete"
    rendered = [" ".join(command) for command, _ in calls]
    custom_copy = next(index for index, command in enumerate(rendered) if "cats-custom-ca.pem" in command and "docker cp" in command)
    trust_install = next(index for index, command in enumerate(rendered) if "docker exec" in command and "cats-patch-ca-bundle.pem" in command)
    repository_copy = next(index for index, command in enumerate(rendered) if "docker cp" in command and "cats-repository" in command)
    overlay = next(index for index, command in enumerate(rendered) if "docker exec" in command and "original-apk" in command)
    copa = next(index for index, command in enumerate(rendered) if command.startswith("copa patch"))
    assert repository_copy < overlay < custom_copy < trust_install < copa
    assert calls[overlay][0][2] == calls[trust_install][0][2]
    assert "apk add --no-cache ca-certificates" in rendered[trust_install]
    assert not any("--allow-untrusted" in command or "--no-check-certificate" in command for command in rendered)
    assert any("rm -f /tmp/cats-repository" in command for command in rendered[trust_install:copa])
    assert any("rm -f /etc/apk/repositories" in command and "original-bundle" in command
               for command in rendered[copa + 1:])
    durable_text = (output / "patch-state.json").read_text(encoding="utf-8") + (output / "patch.log").read_text(encoding="utf-8")
    assert "BEGIN CERTIFICATE" not in durable_text and "MIIB" not in durable_text


def test_repository_verification_exceptions_never_apply_to_ca_installation(monkeypatch, tmp_path):
    config = {"job_id": "verify-bootstrap", "source_mode": "oci", "source_image": "alpine:3.20",
              "output_mode": "download", "repository_policies": {"alpine": {
                  "mode": "custom", "url": "https://retained.invalid/alpine",
                  "verify_tls": False, "verify_packages": False}}}
    code, _, _, calls = run_worker(monkeypatch, tmp_path, config,
                                   grype_report([("CVE-1", "openssl", ["2"])]), grype_report([]))
    assert code == 0
    rendered = [" ".join(command) for command, _ in calls]
    install = next(i for i, command in enumerate(rendered) if "apk add" in command)
    copa = next(i for i, command in enumerate(rendered) if command.startswith("copa patch"))
    assert any("cp /tmp/cats-repository /etc/apk/repositories" in command for command in rendered[:install])
    for flag in ("--no-check-certificate", "--allow-untrusted"):
        assert not any(flag in command for command in rendered[:install + 1])
        assert any(flag in command for command in rendered[install + 1:copa])


def test_uploaded_tar_to_independent_oci_destination(monkeypatch, tmp_path: Path):
    archive = tmp_path / "uploaded.tar"
    make_image_tar(archive)
    config = {
        "job_id": "job2", "source_mode": "upload", "archive_path": str(archive),
        "output_mode": "push", "destination_image": "registry.example/approved/api:patched",
    }
    before = grype_report([("CVE-1", "openssl", ["2.0"])])
    after = grype_report([])
    code, output, state, calls = run_worker(monkeypatch, tmp_path, config, before, after)
    assert code == 0 and state["status"] == "complete"
    logins = [(command, stdin) for command, stdin in calls if command[:2] == ["docker", "login"]]
    assert logins[-1][0][2] == "registry.example"
    assert "destination-secret" not in logins[-1][0]
    assert logins[-1][1] == "destination-secret\n"
    assert any(command[:2] == ["docker", "push"] for command, _ in calls)
    post_scan = max(index for index, (command, _) in enumerate(calls) if command and command[0] == "grype")
    destination_tag = next(index for index, (command, _) in enumerate(calls) if command[:2] == ["docker", "tag"] and command[-1] == config["destination_image"])
    assert post_scan < destination_tag
    assert calls[destination_tag][0][2].startswith("cats-canonical-")
    assert not any(path.name == "docker-config" for path in output.rglob("docker-config"))


def test_failed_job_redacts_and_cleans_credentials(monkeypatch, tmp_path: Path):
    config = {"job_id": "job3", "source_mode": "oci", "source_image": "private.example/api:1", "output_mode": "download"}
    code, output, state, _ = run_worker(monkeypatch, tmp_path, config, grype_report([]), grype_report([]), fail_on="grype")
    assert code == 1 and state["status"] == "failed" and state["phase"] == "scanning_source"
    assert state["failed_stage"] == "scanning_source"
    assert state["stages"]["acquiring_image"]["status"] == "success"
    assert state["stages"]["scanning_source"]["status"] == "failed"
    assert state["stages"]["patching_image"]["reason"] == "not_reached"
    assert "super-secret" not in state["error"]
    diagnostic = state["diagnostic"]
    assert diagnostic["context"]["stage"] == "scanning_source"
    assert diagnostic["context"]["last_successful_stage"] == "acquiring_image"
    assert diagnostic["context"]["tool"] == "grype"
    assert "super-secret" not in json.dumps(diagnostic)
    assert json.loads((output / "patch-result.json").read_text())["diagnostic"] == diagnostic
    assert "super-secret" not in (output / "patch.log").read_text(encoding="utf-8")
    assert not any(path.name == "docker-config" for path in output.rglob("docker-config"))


def test_corrupt_materialized_artifact_fails_patched_scan_stage(monkeypatch, tmp_path: Path):
    config = {"job_id": "job-corrupt", "source_mode": "oci", "source_image": "docker.io/library/alpine:3.20", "output_mode": "download"}
    code, output, state, _ = run_worker(
        monkeypatch, tmp_path, config, grype_report([("CVE-1", "openssl", ["2"])]) , grype_report([]),
        source_credentials=("", ""), corrupt_archive=True,
    )
    assert code == 1 and state["failed_stage"] == "scanning_patched"
    assert state["stages"]["patching_image"]["status"] == "success"
    assert "materialization failure" in state["error"].lower()


def test_post_patch_rootfs_scan_failure_never_falls_back_to_image_sources(monkeypatch, tmp_path: Path):
    config = {"job_id": "job-postscan", "source_mode": "oci", "source_image": "docker.io/library/alpine:3.20", "output_mode": "download"}
    code, _, state, calls = run_worker(
        monkeypatch, tmp_path, config, grype_report([("CVE-1", "openssl", ["2"])]) , grype_report([]),
        fail_on="grype-after", source_credentials=("", ""),
    )
    assert code == 1 and state["failed_stage"] == "scanning_patched"
    assert state["stages"]["patching_image"]["status"] == "success"
    targets = [part for command, _ in calls if command and command[0] == "grype" for part in command if part.startswith("sbom:")]
    assert targets == ["sbom:/source/inventory.json"] * 3


def test_output_archive_must_complete_docker_load_round_trip(monkeypatch, tmp_path: Path):
    config = {"job_id": "job-load-check", "source_mode": "oci", "source_image": "docker.io/library/alpine:3.20", "output_mode": "download"}
    code, _, state, calls = run_worker(
        monkeypatch, tmp_path, config, grype_report([("CVE-1", "openssl", ["2"])]) , grype_report([]),
        fail_on="docker load --input", source_credentials=("", ""),
    )
    assert code == 1 and state["failed_stage"] == "scanning_patched"
    assert any(command[:2] == ["docker", "load"] and "patched-image.tar" in " ".join(command) for command, _ in calls)
    assert not any(command[0] == "grype" and command[1].endswith("patched-rootfs") for command, _ in calls)


def test_push_failure_keeps_validated_download_and_fails_push_stage(monkeypatch, tmp_path: Path):
    config = {"job_id": "job-push-fail", "source_mode": "oci", "source_image": "docker.io/library/alpine:3.20", "output_mode": "push", "destination_image": "registry.example/team/alpine:patched"}
    code, output, state, calls = run_worker(
        monkeypatch, tmp_path, config, grype_report([("CVE-1", "openssl", ["2"])]) , grype_report([]), fail_on="docker push",
    )
    result = json.loads((output / "patch-result.json").read_text(encoding="utf-8"))
    assert code == 1 and state["failed_stage"] == "pushing_image"
    assert state["stages"]["preparing_output"]["status"] == "success"
    assert state["stages"]["pushing_image"]["status"] == "failed"
    assert state["stages"]["completed"] == {"status": "skipped", "reason": "not_reached"}
    assert result["artifact_available"] is True and result["delivery_status"] == "failed"
    assert (output / "grype-before.json").is_file() and (output / "grype-after.json").is_file()
    assert not any(command[0] == "cosign" for command, _ in calls)
    assert config["destination_image"] in result["delivery_error"]


def test_stage_snapshot_survives_memory_loss_and_refresh(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(portal_main, "PATCH_JOB_ROOT", tmp_path)
    portal_main.PATCH_JOBS.clear()
    job_id = "refreshjob"
    portal_main.PATCH_JOBS[job_id] = {
        "job_id": job_id, "status": "queued", "phase": "queued",
        "output_mode": "download", "stages": initial_patch_stages("download"),
    }
    for phase in ("acquiring_image", "scanning_source", "patching_image", "scanning_patched"):
        portal_main._patch_job_update(job_id, status="running", phase=phase)
    portal_main._patch_job_update(job_id, status="failed", phase="scanning_patched")
    expected = dict(portal_main.PATCH_JOBS[job_id]["stages"])
    portal_main.PATCH_JOBS.clear()
    restored = portal_main._load_patch_job(job_id)
    assert restored["status"] == "failed" and restored["stages"] == expected
    assert restored["stages"]["patching_image"]["status"] == "success"


def test_worker_service_removes_ephemeral_job_inputs(monkeypatch, tmp_path: Path):
    class FinishedProcess:
        def wait(self):
            return 0

    job_root = tmp_path / "jobs"
    input_root = job_root / "job4" / "input"
    input_root.mkdir(parents=True)
    (input_root / "uploaded-image.tar").write_bytes(b"temporary-image")
    config_path = job_root / "job4" / "job-config.json"
    config_path.write_text('{"source_image":"private.example/api:1"}', encoding="utf-8")
    secrets = ["source-secret", "destination-secret"]

    monkeypatch.setattr(patch_service, "JOB_ROOT", job_root)
    patch_service.PROCESSES["job4"] = FinishedProcess()
    patch_service._watch("job4", patch_service.PROCESSES["job4"], secrets)

    assert secrets == ["", ""]
    assert not input_root.exists()
    assert not config_path.exists()
    assert "job4" not in patch_service.PROCESSES


def test_worker_binds_trusted_scanner_snapshot_and_records_digest(monkeypatch, tmp_path):
    from app.scanner_inputs import snapshot_digest
    source = tmp_path / "scanner-db"
    source.mkdir()
    (source / "vulnerability.db").write_bytes(b"trusted database")
    digest = snapshot_digest(source)
    monkeypatch.setenv("CATS_PATCH_GRYPE_DB_SNAPSHOT", str(source))
    monkeypatch.setenv("CATS_PATCH_GRYPE_DB_DIGEST", digest)
    config = {"job_id": "bound", "source_mode": "oci", "source_image": "docker.io/library/alpine:3.20", "output_mode": "download"}
    code, output, state, calls = run_worker(monkeypatch, tmp_path, config,
        grype_report([("CVE-1", "openssl", ["2"])]), grype_report([]))
    assert code == 0
    assert json.loads((output / "patch-result.json").read_text())["scanner_input_digest"] == digest


def test_worker_uses_current_published_scanner_generations(monkeypatch, tmp_path):
    from app.scan_intelligence import publish_generation
    from app.scanner_inputs import snapshot_digest
    expected = {}
    for scanner, filename in (("grype", "6/vulnerability.db"), ("trivy", "db/trivy.db")):
        source = tmp_path / (scanner + "-published")
        source.mkdir()
        # A legacy image database must not override the selected refresh.
        (source / "old.db").write_bytes(b"old image database")
        stage = tmp_path / (scanner + "-current")
        database = stage / filename
        database.parent.mkdir(parents=True)
        database.write_bytes((scanner + " current database").encode())
        expected[scanner] = snapshot_digest(stage)
        publish_generation(stage, source, scanner, {})
        monkeypatch.setenv("CATS_SCAN_" + scanner.upper() + "_SOURCE", str(source))

    pin = patch_worker.pin_databases
    observed = {}
    def inspect_pinned(environment, workspace):
        result = pin(environment, workspace)
        observed["grype"] = snapshot_digest(environment["GRYPE_DB_CACHE_DIR"])
        observed["trivy"] = snapshot_digest(environment["TRIVY_CACHE_DIR"])
        return result
    monkeypatch.setattr(patch_worker, "pin_databases", inspect_pinned)
    config = {"job_id": "current-db", "source_mode": "oci", "source_image": "docker.io/library/alpine:3.20", "output_mode": "download"}
    code, output, state, calls = run_worker(monkeypatch, tmp_path, config,
        grype_report([("CVE-1", "openssl", ["2"])]), grype_report([]))
    assert code == 0
    assert observed == expected
    assert json.loads((output / "patch-result.json").read_text())["scanner_input_digest"] == expected["grype"]


def test_worker_rejects_snapshot_mismatch_before_registry_access(monkeypatch, tmp_path):
    source = tmp_path / "scanner-db"
    source.mkdir()
    (source / "db").write_bytes(b"untrusted")
    monkeypatch.setenv("CATS_PATCH_GRYPE_DB_SNAPSHOT", str(source))
    monkeypatch.setenv("CATS_PATCH_GRYPE_DB_DIGEST", "sha256:" + "0" * 64)
    config = {"job_id": "bad-bound", "source_mode": "oci", "source_image": "docker.io/library/alpine:3.20", "output_mode": "download"}
    code, output, state, calls = run_worker(monkeypatch, tmp_path, config, grype_report([]), grype_report([]))
    assert code == 1
    assert not calls
    assert "digest does not match" in state["error"]


def test_worker_refuses_publication_when_bound_database_changes(monkeypatch, tmp_path):
    class ChangedSnapshot:
        digest = "sha256:" + "a" * 64
        checks = 0
        def verify(self):
            self.checks += 1
            if self.checks > 1:
                raise RuntimeError("Bound scanner database changed during patch execution")
    monkeypatch.setattr(patch_worker, "bind_scanner_snapshot", lambda *args: ChangedSnapshot())
    config = {"job_id": "changed-bound", "source_mode": "oci", "source_image": "docker.io/library/alpine:3.20", "output_mode": "push", "destination_image": "registry/output:test"}
    code, output, state, calls = run_worker(monkeypatch, tmp_path, config,
        grype_report([("CVE-1", "openssl", ["2"])]), grype_report([]))
    assert code == 1
    assert "database changed" in state["error"]
    assert not any(command[:2] == ["docker", "push"] for command, _ in calls)


@pytest.mark.parametrize("cancel_after", ["grype", "copa", "syft"])
def test_durable_cancel_request_prevents_publication(monkeypatch, tmp_path, cancel_after):
    monkeypatch.setattr(patch_worker.shutil, "which", lambda name: f"/usr/bin/{name}")
    config = {"job_id": "cancelled", "source_mode": "oci", "remediation_evidence": True,
              "source_image": "docker.io/library/alpine:3.20", "output_mode": "download"}
    code, output, state, calls = run_worker(
        monkeypatch, tmp_path, config,
        grype_report([("CVE-1", "openssl", ["2.0"])]), grype_report([]),
        cancel_after=cancel_after, source_credentials=("", ""))
    assert code == 2
    assert state["status"] == "cancelled"
    assert not (output / "patch-result.json").exists()
    assert not any(command[:2] == ["docker", "push"] for command, _ in calls)


@pytest.mark.parametrize("mode", ["cancel", "timeout", "success"])
def test_cancellable_command_real_process(tmp_path, mode):
    import os
    import subprocess
    import sys
    import time
    from app.patching import _cancellable_command

    marker = tmp_path / "started"
    script = "import pathlib,sys,time; pathlib.Path(sys.argv[1]).write_text('started'); time.sleep(float(sys.argv[2])); print('finished')"
    started = time.monotonic()
    def checkpoint():
        if mode == "cancel" and marker.exists():
            raise RuntimeError("operator cancelled")
    kwargs = dict(env=dict(os.environ), stdin=None, stdout=subprocess.PIPE,
                  timeout=0.3 if mode == "timeout" else 10, checkpoint=checkpoint)
    command = [sys.executable, "-c", script, str(marker), "0" if mode == "success" else "30"]
    if mode == "success":
        result = _cancellable_command(command, **kwargs)
        assert result.returncode == 0
        assert result.stdout.strip() == "finished"
    else:
        error = RuntimeError if mode == "cancel" else subprocess.TimeoutExpired
        with pytest.raises(error):
            _cancellable_command(command, **kwargs)
        assert time.monotonic() - started < 8
    assert marker.exists()


def test_bound_trust_preparation_uses_retained_repository_before_install(monkeypatch, tmp_path):
    from types import SimpleNamespace
    binding = SimpleNamespace(manifest={"spec": {"network": "isolated-inputs"}},
        scanner_root=tmp_path, identity={"scanner_database_digest": "sha256:" + "a" * 64},
        close=lambda: None)
    monkeypatch.setattr(patch_worker, "consume_binding", lambda *_: binding)
    monkeypatch.setattr(patch_worker, "bind_scanner_snapshot", lambda *_: None)
    config = {"job_id": "bound-trust", "source_mode": "oci", "source_image": "alpine:3.20",
        "output_mode": "download", "repository_policies": {"alpine": {
            "mode": "custom", "url": "https://retained.invalid/alpine"}}}
    code, _, _, calls = run_worker(monkeypatch, tmp_path, config, grype_report([]),
        grype_report([]), fail_on="update-ca-certificates")
    assert code == 1
    commands = [command for command, _ in calls]
    container = next(c for c in commands if c[:3] == ["docker", "run", "-d"])
    assert container[container.index("--network") + 1] == "isolated-inputs"
    rendered = [" ".join(c) for c in commands]
    overlay = next(i for i, c in enumerate(rendered) if "docker exec" in c and "original-apk" in c)
    install = next(i for i, c in enumerate(rendered) if "apk add" in c)
    assert overlay < install
