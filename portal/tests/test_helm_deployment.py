"""Exercise the CATS chart with Helm's values merging and template renderer."""
import json
from pathlib import Path
import shutil
import subprocess

import pytest
import yaml


CHART = Path(__file__).resolve().parents[2] / "deploy/helm/cats"
HELM = shutil.which("helm")
pytestmark = pytest.mark.skipif(HELM is None, reason="Helm CLI required to render the chart")


def render(*settings):
    args = [HELM, "template", "cats", str(CHART)]
    for setting in settings:
        args.extend(["--set", setting])
    output = subprocess.run(args, check=True, capture_output=True, text=True, timeout=30).stdout
    return {(doc["kind"], doc["metadata"]["name"]): doc for doc in yaml.safe_load_all(output) if doc}


def pod(manifests, name):
    return manifests["Deployment", name]["spec"]["template"]["spec"]


def environment(container):
    return {entry["name"]: entry for entry in container["env"]}


@pytest.fixture(scope="module")
def full():
    return render("existingSecret=release-credentials", "ingress.enabled=true",
                  "ingress.portalHost=portal.example.test", "ingress.ociHost=oci.example.test",
                  "ingress.tlsSecret=example-tls", "ingress.trustedProxyIPs[0]=192.0.2.10")


def test_databases_have_independent_data_and_credentials(full):
    for name, key in [("cats-db", "PGPASSWORD"), ("cats-intel-db", "INTELLIGENCE_DB_PASSWORD")]:
        service = full["Service", name]
        spec = full["StatefulSet", name]["spec"]
        assert spec["serviceName"] == name
        assert service["spec"]["selector"].items() <= spec["template"]["metadata"]["labels"].items()
        container = spec["template"]["spec"]["containers"][0]
        assert environment(container)["POSTGRES_PASSWORD"]["valueFrom"]["secretKeyRef"] == {
            "name": "release-credentials", "key": key,
        }
        claim, = spec["volumeClaimTemplates"]
        assert claim["metadata"]["name"] == container["volumeMounts"][0]["name"]
        assert claim["spec"]["accessModes"] == ["ReadWriteOnce"]
    assert full["PersistentVolumeClaim", "cats-data"]["metadata"]["annotations"]["helm.sh/resource-policy"] == "keep"


def test_scanner_uses_private_control_and_discovery_reads_portal_uploads(full):
    scanner, = pod(full, "cats-scan-worker")["containers"]
    env = environment(scanner)
    control = full["Service", "cats-control"]
    assert control["spec"].get("type", "ClusterIP") == "ClusterIP"
    assert env["CATS_SCAN_PORTAL_URL"]["value"] == "http://cats-control:8001"
    assert [port["port"] for port in control["spec"]["ports"]] == [8001]
    hosts = {rule["host"]: {path["backend"]["service"]["name"] for path in rule["http"]["paths"]}
             for (kind, _), resource in full.items() if kind == "Ingress"
             for rule in resource["spec"]["rules"]}
    assert hosts == {"portal.example.test": {"cats-portal"}, "oci.example.test": {"cats-oci"}}
    assert env["CATS_SCAN_WORKER_TOKEN"]["valueFrom"]["secretKeyRef"]["name"] == "release-credentials"
    assert not {"PGPASSWORD", "DATABASE_URL", "CATS_BOOTSTRAP_PASSWORD", "CATS_CONFIG_ENCRYPTION_KEY"} & env.keys()
    assert not scanner.get("envFrom")

    upload_mounts = []
    for name in ("cats-portal", "cats-discovery-worker"):
        spec = pod(full, name)
        container, = spec["containers"]
        mount, = [item for item in container["volumeMounts"] if item["mountPath"] == "/data/discovery-uploads"]
        volume, = [item for item in spec["volumes"] if item["name"] == mount["name"]]
        assert volume["persistentVolumeClaim"]["claimName"] == "cats-data"
        upload_mounts.append(mount)
    writer, reader = upload_mounts
    assert reader["subPath"] == writer["subPath"]
    assert reader["readOnly"] and not writer.get("readOnly")


def test_replica_has_only_operational_database_and_no_action_workers():
    replica = render("mode=replica")
    assert ("StatefulSet", "cats-db") in replica
    assert ("StatefulSet", "cats-intel-db") not in replica
    assert ("Deployment", "cats-scan-worker") not in replica
    assert ("Service", "cats-control") not in replica
    assert environment(pod(replica, "cats-portal")["containers"][0])["CATS_MODE"]["value"] == "replica"


def test_external_databases_and_existing_claim_serve_all_pods():
    manifests = render("database.enabled=false", "database.host=operational.example.test",
                       "intelligenceDatabase.enabled=false", "intelligenceDatabase.host=intel.example.test",
                       "persistence.existingClaim=retained-data")
    assert not any(kind in {"StatefulSet", "PersistentVolumeClaim"} for kind, _ in manifests)
    assert ("Service", "cats-db") not in manifests and ("Service", "cats-intel-db") not in manifests
    env = environment(pod(manifests, "cats-portal")["containers"][0])
    assert "@operational.example.test:" in env["DATABASE_URL"]["value"]
    assert "@intel.example.test:" in env["INTELLIGENCE_DATABASE_URL"]["value"]
    mounted_claims = {volume["persistentVolumeClaim"]["claimName"]
                      for (kind, _), doc in manifests.items() if kind in {"Deployment", "Job"}
                      for volume in doc["spec"]["template"]["spec"].get("volumes", [])
                      if "persistentVolumeClaim" in volume}
    assert mounted_claims == {"retained-data"}


def test_tls_proxy_settings_reach_public_servers_only(full):
    for name in ("cats-portal", "cats-oci"):
        server, = pod(full, name)["containers"]
        assert server["args"] == ["--proxy-headers", "--forwarded-allow-ips", "192.0.2.10"]
        assert environment(server)["CATS_PUBLIC_URL"]["value"] == "https://portal.example.test"
    assert pod(full, "cats-control")["containers"][0]["args"] == ["--no-proxy-headers"]


def test_only_opted_in_patch_broker_gets_host_socket(full):
    def host_paths(manifests):
        return [(name, volume["hostPath"]) for (kind, name), doc in manifests.items()
                if kind == "Deployment" for volume in doc["spec"]["template"]["spec"].get("volumes", [])
                if "hostPath" in volume]

    assert host_paths(full) == []
    assert ("Service", "cats-patch-worker") not in full
    patch = render("actionWorkers.patchDockerSocket=/run/docker.sock")
    assert host_paths(patch) == [("cats-patch-worker", {"path": "/run/docker.sock", "type": "Socket"})]
    for name in ("cats-portal", "cats-remediation-worker"):
        for manifests, address in [(full, "127.0.0.1"), (patch, "cats-patch-worker")]:
            env = environment(pod(manifests, name)["containers"][0])
            assert env["CATS_PATCH_WORKER_URL"]["value"] == f"http://{address}:8010"
            assert ("CATS_PATCH_WORKER_TOKEN" in env) == (manifests is patch)


def test_export_workers_locate_the_same_job_files_as_portal(full):
    portal, = pod(full, "cats-portal")["containers"]
    portal_mounts = {item["subPath"]: item["mountPath"] for item in portal["volumeMounts"] if "subPath" in item}
    export_spec = pod(full, "cats-export-worker")
    assert 10003 in export_spec["securityContext"]["supplementalGroups"]
    export, = export_spec["containers"]
    env = environment(export)
    for key, subpath in (("PUBLIC", "public_jobs"), ("PATCH", "patch_jobs"), ("REMEDIATION", "remediation_jobs")):
        mount, = [item for item in export["volumeMounts"] if item.get("subPath") == subpath]
        assert env[f"CATS_{key}_JOB_ROOT"]["value"] == mount["mountPath"] == portal_mounts[subpath]


def test_discovery_seccomp_matches_capability_free_amd64_docker_profile():
    source = json.loads((CHART.parents[1] / "discovery-seccomp.json").read_text(encoding="utf-8"))
    profile = json.loads((CHART / "files/discovery-seccomp-amd64.json").read_text(encoding="utf-8"))
    amd64 = next(entry for entry in source["archMap"] if entry["architecture"] == "SCMP_ARCH_X86_64")
    expected_rules = []
    for rule in source["syscalls"]:
        includes = rule.get("includes", {})
        excludes = rule.get("excludes", {})
        assert set(includes) <= {"arches", "caps", "minKernel"}
        assert set(excludes) <= {"arches", "caps"}
        if includes.get("caps") or includes.get("minKernel"):
            continue
        if includes.get("arches") and "amd64" not in includes["arches"]:
            continue
        if "amd64" in excludes.get("arches", []):
            continue
        expected_rules.append({k: v for k, v in rule.items() if k not in {"includes", "excludes", "comment"}})

    assert profile == {
        "defaultAction": source["defaultAction"],
        "defaultErrnoRet": source["defaultErrnoRet"],
        "architectures": [amd64["architecture"], *amd64["subArchitectures"]],
        "syscalls": expected_rules,
    }
