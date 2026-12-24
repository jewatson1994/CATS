"""Security contract shared by the shipped worker deployment topologies."""
from pathlib import Path
import re

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[2]
WORKERS = ("discovery-worker", "scan-worker", "patch-worker", "remediation-worker")


@pytest.mark.parametrize("template", [
    "compose.local.yaml", "compose.main.yaml", "compose.replica.yaml", "compose.replica.external-ingress.yaml",
])
def test_audit_forwarder_starts_after_portal_and_only_receives_forwarding_credentials(template):
    services = yaml.safe_load((ROOT / "templates" / template).read_text(encoding="utf-8"))["services"]
    replica = "replica" in template
    name = "replica-audit-reporter" if replica else "audit-forward-worker"
    forwarder = services[name]
    assert forwarder["image"] == services["portal"]["image"]
    assert forwarder["entrypoint"] == []
    module = "app.replica_audit_reporter" if replica else "app.audit_forward_worker"
    assert forwarder["command"] == ["python", "-B", "-u", "-m", module]
    assert forwarder["depends_on"] == {"portal": {"condition": "service_healthy"}}
    assert forwarder["restart"] == "unless-stopped"
    expected_env = {"DATABASE_URL", "PGPASSWORD", "PGAPPNAME", "CATS_OPERATIONAL_LOG_RETENTION_DAYS",
                    "CATS_OPERATIONAL_LOG_MAX_ROWS", "CATS_OPERATIONAL_QUEUE_MAX_ROWS"}
    if replica:
        expected_env.update({"CATS_MODE", "CATS_AUDIT_HQ_URL", "CATS_AUDIT_HQ_TOKEN", "CATS_AUDIT_HQ_CA_B64"})
        assert forwarder["environment"]["CATS_MODE"] == "replica"
        assert "audit-forward-worker" not in services
    else:
        expected_env.add("CATS_CONFIG_ENCRYPTION_KEY")
    assert set(forwarder["environment"]) == expected_env
    assert forwarder["environment"]["DATABASE_URL"] == services["portal"]["environment"]["DATABASE_URL"]
    assert forwarder["user"] == "65534:65534"
    assert forwarder["cap_drop"] == ["ALL"]
    assert forwarder["read_only"] is True
    assert "ports" not in forwarder and "volumes" not in forwarder


@pytest.mark.parametrize("path", ["templates/compose.local.yaml", "templates/compose.main.yaml"])
def test_every_action_worker_has_setup_policy_and_runtime_probe(path):
    services = yaml.safe_load((ROOT / path).read_text(encoding="utf-8"))["services"]
    for name in WORKERS:
        service = services[name]
        assert service["init"] is True
        seccomp = "../deploy/discovery-seccomp.json" if path == "templates/compose.main.yaml" else "./deploy/discovery-seccomp.json"
        assert service["security_opt"] == ["no-new-privileges:true", "seccomp=" + seccomp]
        assert not service.get("privileged", False)
        assert "SYS_ADMIN" not in service.get("cap_add", [])
        probe = " ".join(service["healthcheck"]["test"])
        assert "app.rendering" in probe and "--probe" in probe
        assert service["healthcheck"]["timeout"] == "15s"
    discovery = services["discovery-worker"]
    assert discovery["user"] == "10003:10003"
    assert discovery["cap_drop"] == ["ALL"]
    assert discovery["read_only"] is True
    assert not any("docker.sock" in str(mount) for mount in discovery["volumes"])
    for name in ("scan-worker", "patch-worker"):
        assert "security_grype_db:/opt/catscan/grype-db:ro" in services[name]["volumes"]
        assert "security_trivy_db:/opt/catscan/trivy-cache:ro" in services[name]["volumes"]
    # The common background-worker anchor must not grant native-tool setup or
    # advertise renderer health for unrelated services.
    for name in ("security-data-worker", "risk-worker", "export-worker", "provisioning-worker"):
        assert "seccomp=./deploy/discovery-seccomp.json" not in services[name].get("security_opt", [])
        assert "app.rendering" not in " ".join(services[name].get("healthcheck", {}).get("test", []))
    for service in services.values():
        for mount in service.get("tmpfs", []):
            if str(mount).startswith("/tmp:"):
                assert "mode=1777" in mount


@pytest.mark.parametrize("path", ["templates/compose.local.yaml", "templates/compose.main.yaml",
                                  "templates/compose.replica.yaml", "templates/compose.replica.external-ingress.yaml"])
def test_portal_workers_have_independent_budgets_and_only_required_storage(path):
    services = yaml.safe_load((ROOT / path).read_text(encoding="utf-8"))["services"]
    replica = "replica" in path
    expected = {"polling-worker": ["replica_evidence:/var/lib/cats", "/var/cache/cats-polling"] if replica else [
        "remediation_jobs:/tmp/cats-remediation-jobs", "discovery_uploads:/data/discovery-uploads",
        "public_jobs:/tmp/cats-public-jobs", "/var/cache/cats-polling"
    ]}
    if replica:
        assert "settings-worker" not in services
    else:
        expected["settings-worker"] = []
    for name, volumes in expected.items():
        worker = services[name]
        assert worker["command"] == ["python", "-m", "app." + name.replace("-", "_")]
        assert worker["cpu_shares"] < services["portal"]["cpu_shares"]
        assert worker["cpus"] and worker["mem_limit"] and worker["pids_limit"]
        assert worker["read_only"] and worker["cap_drop"] == ["ALL"]
        assert worker["depends_on"]["portal"]["condition"] == "service_healthy"
        assert not worker.get("ports") and worker["volumes"] == volumes
        env = worker["environment"]
        assert not {"CATS_BOOTSTRAP_PASSWORD", "PIPELINE_API_TOKEN", "CATS_SCAN_WORKER_TOKEN"} & env.keys()
        if name == "polling-worker":
            path = "/var/lib/cats/replica" if replica else "/tmp/cats-remediation-jobs/approved-releases/replica"
            assert env["CATS_REPLICA_STORAGE"] == path
            assert worker["tmpfs"] == ["/tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777"]
            assert env["CATS_POLLING_VERIFY_DIR"] == "/var/cache/cats-polling/verify"
            assert env["CATS_REPLICA_SYNC_ENABLED"] == "${CATS_REPLICA_SYNC_ENABLED:-true}"
        for pool in ("CATS_DB", "CATS_DB_BACKGROUND"):
            size = 4 if name == "polling-worker" and not replica and pool == "CATS_DB_BACKGROUND" else 2
            assert env[pool + "_POOL_SIZE"] == size
            assert env[pool + "_MAX_OVERFLOW"] == 0


def test_apparmor_overlay_is_scoped_and_preserves_seccomp():
    overlay = yaml.safe_load((ROOT / "deploy/compose.worker-apparmor.yaml").read_text())
    assert set(overlay["services"]) == set(WORKERS)
    for service in overlay["services"].values():
        # A single appended item preserves base options without duplicate keys.
        assert service == {"security_opt": ["apparmor=cats-worker-actions"]}
    profile = (ROOT / "deploy/cats-worker-actions.apparmor").read_text()
    assert "profile cats-worker-actions" in profile
    assert "unconfined" not in profile.replace("peer=unconfined", "")
    assert "deny /{,oldroot/}proc/sys/** wklx," in profile
    assert "deny /{,oldroot/}sys/** wklx," in profile
    # Loopback setup uses AF_NETLINK/SOCK_RAW. A cross-family raw deny wins
    # over the network allow and silently breaks every worker's health probe.
    assert "\n  network," in profile
    assert "deny network raw," not in profile
    assert "deny network netlink" not in profile
    for restriction in ("inet raw", "inet6 raw", "packet", "vsock", "alg"):
        assert f"deny network {restriction}," in profile
    # Bubblewrap setup needs propagation and mounts only under its temporary root.
    assert "mount options=(rw,rslave,silent) -> /," in profile
    # After pivoting into the temporary root, fd-based setup needs a precise
    # proc bind, then private propagation before detaching the original root.
    assert "mount options=(rw,rbind,silent) /oldroot/proc/ -> /proc/," in profile
    assert "mount options=(rw,rprivate,silent) -> /oldroot/," in profile
    assert "\n  mount," not in profile


def test_standalone_scanner_builds_shared_actions_from_root_context():
    scanner = yaml.safe_load((ROOT / "cats-scanner/compose.yaml").read_text())["services"]["catscan"]
    assert scanner["build"]["context"] == ".."
    assert scanner["build"]["dockerfile"] == "cats-scanner/Dockerfile"
    assert "seccomp=../deploy/discovery-seccomp.json" in scanner["security_opt"]
    dockerfile = (ROOT / "cats-scanner/Dockerfile").read_text()
    assert "portal/app/rendering.py portal/app/scan_runtime.py" in dockerfile
    assert "portal/app/action_supervisor.py" in dockerfile
    assert "COPY portal/app/scanner_errors.py /app/app/" in dockerfile
    assert "portal/app/scanner_actions.py portal/app/scanner_inputs.py /app/app/" in dockerfile
    assert "COPY scanning-main/scripts /opt/cats/scanning/scripts" in dockerfile
    assert "ENV PYTHONPATH=/app CATS_SCANNING_ROOT=/opt/cats/scanning" in dockerfile
    assert "verify-worker-tools.py" in dockerfile
    for tool in ("SYFT", "GRYPE", "COMPOSE"):
        assert re.search(rf"^ARG {tool}_VERSION=\d+\.\d+\.\d+$", dockerfile, re.M)
        assert re.search(rf"^ARG {tool}_SHA256=[a-f0-9]{{64}}$", dockerfile, re.M)
    assert 'echo "${COMPOSE_SHA256}  /tmp/docker-compose" | sha256sum -c -' in dockerfile
    ignore = (ROOT / "cats-scanner/Dockerfile.dockerignore").read_text().splitlines()
    assert "**" in ignore
    assert "!portal/app/rendering.py" in ignore
    assert "!portal/app/action_supervisor.py" in ignore
    assert "!portal/app/scanner_errors.py" in ignore
