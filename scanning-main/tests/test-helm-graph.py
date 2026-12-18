import importlib.util
import json
from collections import Counter
from pathlib import Path
import shutil
import subprocess
import tarfile

import pytest


SCRIPT = Path(__file__).parents[1] / "scripts" / "discover-helm-graph.py"
SPEC = importlib.util.spec_from_file_location("discover_helm_graph", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def chart(root: Path, relative: str, name: str, version: str = "1.0.0") -> Path:
    path = root / relative
    (path / "templates").mkdir(parents=True)
    (path / "Chart.yaml").write_text(f"apiVersion: v2\nname: {name}\nversion: {version}\n", encoding="utf-8")
    (path / "values.yml").write_text("image: example.invalid/" + name + ":1\n", encoding="utf-8")
    (path / "templates" / "deployment.yaml").write_text("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: " + name + "\n", encoding="utf-8")
    return path


def discover(root: Path):
    output = root / "graph.json"
    entries = root / "entries.jsonl"
    import sys
    old = sys.argv
    try:
        sys.argv = [str(SCRIPT), "--root", str(root), "--output", str(output), "--entries", str(entries)]
        assert MODULE.main() == 0
    finally:
        sys.argv = old
    return json.loads(output.read_text(encoding="utf-8")), [json.loads(line) for line in entries.read_text(encoding="utf-8").splitlines() if line]


def test_chart_ids_survive_relocation_and_override_changes(tmp_path):
    original, moved = tmp_path / "prepare", tmp_path / "evaluate"
    chart(original, "apps/api", "api")
    chart(original, "apps/standalone", "standalone")
    release = ("services:\n  customer:\n    chart: ./apps/api\n    set: {enabled: true}\n"
               "  admin:\n    chart: ./apps/api\n    set: {enabled: false}\n"
               "  remote:\n    chart: oci://registry.example.invalid/app\n    set: {enabled: true}\n")
    (original / "release.yaml").write_text(release)
    shutil.copytree(original, moved)
    (moved / "release.yaml").write_text(release.replace("true", "false"))
    before, after = (discover(directory)[1] for directory in (original, moved))

    def ids(entries):
        return {(entry["name"], entry.get("instance")): entry["chart_id"] for entry in entries}

    assert len(set(ids(before).values())) == 4
    assert ids(before) == ids(after)
    assert next(x for x in before if x.get("instance") == "customer")["set"] != next(
        x for x in after if x.get("instance") == "customer")["set"]


def count_yaml_reads(monkeypatch):
    reads = Counter()
    original_read_text = Path.read_text

    def read_text(path, *args, **kwargs):
        if path.suffix.lower() in {".yaml", ".yml"} and path.name != "Chart.yaml":
            reads[path.resolve()] += 1
        return original_read_text(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", read_text)
    return reads


def test_yaml_inventory_reads_siblings_and_nested_sources_once(tmp_path, monkeypatch):
    chart(tmp_path, "apps/api", "api")
    parent = chart(tmp_path, "apps/platform", "platform")
    nested = chart(tmp_path, "apps/platform/components/nested", "nested")
    chart(tmp_path, "apps/worker", "worker")
    (parent / "values.yml").write_text(
        "services:\n  nestedInstance:\n    chart: ./components/nested\n", encoding="utf-8")
    (nested / "values.yml").write_text(
        "services:\n  helper:\n    chart: helper\n    repository: https://charts.example.invalid\n",
        encoding="utf-8")
    (tmp_path / "first.yaml").write_text("replicas: 2\n", encoding="utf-8")
    (tmp_path / "second.yaml").write_text("replicas: 3\n", encoding="utf-8")
    (tmp_path / "release.yaml").write_text(
        "services:\n  customer:\n    chart: ./apps/api\n    values: [first.yaml, second.yaml]\n"
        "---\nservices:\n  admin:\n    chart: ./apps/api\n    values: [second.yaml, first.yaml]\n",
        encoding="utf-8")
    sources = {path.resolve() for path in tmp_path.rglob("*")
               if path.suffix in {".yaml", ".yml"} and path.name != "Chart.yaml"}
    reads = count_yaml_reads(monkeypatch)

    graph, entries = discover(tmp_path)

    instances = {entry["instance"]: entry for entry in entries if entry.get("name") == "api"}
    assert set(instances) == {"customer", "admin"}
    assert all(entry["parent_chart_name"] == "Root" and entry["declared_by"] == "release.yaml"
               for entry in instances.values())
    assert instances["customer"]["values"] == [str(tmp_path / "first.yaml"), str(tmp_path / "second.yaml")]
    assert instances["admin"]["values"] == [str(tmp_path / "second.yaml"), str(tmp_path / "first.yaml")]
    assert any(reference.get("reference") == "./components/nested"
               and reference.get("parent_chart_name") == "platform" for reference in graph["references"])
    assert any(reference.get("reference") == "helper"
               and reference.get("parent_chart_name") == "nested" for reference in graph["references"])
    assert reads == Counter({path: 1 for path in sources})


def test_yaml_inventory_does_not_reload_malformed_sources(tmp_path, monkeypatch):
    for name in ("alpha", "beta", "gamma"):
        chart(tmp_path, name, name)
    broken = tmp_path / "broken.yaml"
    broken.write_text("services: [unterminated\n", encoding="utf-8")
    release = tmp_path / "release.yaml"
    release.write_text("services:\n  healthy:\n    chart: ./beta\n", encoding="utf-8")
    reads = count_yaml_reads(monkeypatch)

    _, entries = discover(tmp_path)

    assert any(entry.get("instance") == "healthy" for entry in entries)
    assert reads[broken.resolve()] == 1
    assert reads[release.resolve()] == 1


def test_yaml_inventory_prunes_skipped_trees_but_reads_extracted_packages(tmp_path, monkeypatch):
    healthy = chart(tmp_path, "healthy", "healthy")
    source = chart(tmp_path, "staging/packaged", "packaged")
    (source / "values.yml").write_text(
        "services:\n  packageHelper:\n    chart: helper\n    repository: https://charts.example.invalid\n",
        encoding="utf-8")
    with tarfile.open(tmp_path / "packaged.tgz", "w:gz") as archive:
        archive.add(source, arcname="packaged")
    shutil.rmtree(tmp_path / "staging")
    chart(tmp_path, "results/ignored", "ignored")
    chart(healthy, "helm-rendered/ignored-nested", "ignored-nested")
    skipped = {(tmp_path / "results").resolve(), (healthy / "helm-rendered").resolve()}
    traversed_skipped = []
    original_scandir = MODULE.os.scandir

    def scandir(path):
        if not isinstance(path, int):
            resolved = Path(path).resolve()
            if any(resolved == directory or directory in resolved.parents for directory in skipped):
                traversed_skipped.append(resolved)
        return original_scandir(path)

    reads = count_yaml_reads(monkeypatch)
    with monkeypatch.context() as traversal_patch:
        traversal_patch.setattr(MODULE.os, "scandir", scandir)
        graph, entries = discover(tmp_path)

    assert {item["chart"] for item in graph["charts"]} == {"healthy", "packaged"}
    assert any(entry.get("instance") == "packageHelper" for entry in entries)
    reference, = [item for item in graph["references"] if item.get("instance") == "packageHelper"]
    assert reference["parent_chart_name"] == "packaged"
    extracted_values = Path(reference["source_path"])
    assert ".cats-helm-graph" in extracted_values.parts
    assert reads[extracted_values.resolve()] == 1
    assert traversed_skipped == []


def test_unconventional_recursive_yaml_references_and_instances(tmp_path):
    chart(tmp_path, "root", "platform")
    chart(tmp_path, "random/stuff/frontend", "frontend")
    chart(tmp_path, "backend/weird/backend-chart", "backend")
    chart(tmp_path, "components/auth", "auth")
    chart(tmp_path, "deep/one/two/three/worker", "worker")
    (tmp_path / "root" / "values.yml").write_text(
        """platform:\n  fleet:\n    - location: ../random/stuff/frontend\n      overrides: {mode: customer}\n    - location: ../backend/weird/backend-chart\n      overrides: {mode: admin}\n  opaque:\n    nested:\n      target: ../components/auth\n""", encoding="utf-8")
    (tmp_path / "backend" / "weird" / "backend-chart" / "values.yml").write_text(
        """anything:\n  next: ../../../deep/one/two/three/worker\n""", encoding="utf-8")
    graph, entries = discover(tmp_path)
    names = {item["chart"] for item in graph["charts"]}
    assert {"platform", "frontend", "backend", "auth", "worker"} <= names
    backend_instances = [item for item in entries if item.get("name") == "backend"]
    assert backend_instances
    assert all(item.get("chart_id") for item in backend_instances)
    assert any(item.get("context", {}).get("values") for item in backend_instances)


def test_arbitrary_yaml_key_resolving_to_chart_is_high_confidence(tmp_path):
    chart(tmp_path, "components/backend/chart", "backend")
    (tmp_path / "config.yml").write_text(
        "something:\n  completely:\n    arbitrary:\n      banana:\n        location: ./components/backend/chart\n",
        encoding="utf-8",
    )
    graph, entries = discover(tmp_path)
    assert any(item.get("name") == "backend" and item.get("discovery_source_file") == "config.yml" for item in entries)
    assert any(item.get("reference") == "./components/backend/chart" and item.get("confidence") == "HIGH" for item in graph["references"])


@pytest.mark.parametrize("values", ["production.yaml", ["production.yaml", "../overrides.yaml"]])
def test_values_files_reach_render_entries_in_declared_order(tmp_path, values):
    chart(tmp_path, "app", "app")
    config = tmp_path / "config"
    config.mkdir()
    (config / "production.yaml").write_text("cluster: {name: production}\n", encoding="utf-8")
    (tmp_path / "overrides.yaml").write_text("replicas: 2\n", encoding="utf-8")
    (config / "release.yaml").write_text(MODULE.yaml.safe_dump({
        "services": {"production": {"chart": "../app", "values": values}},
    }), encoding="utf-8")
    _, entries = discover(tmp_path)
    entry, = [item for item in entries if item.get("instance") == "production"]
    expected = [str(config / "production.yaml")]
    if isinstance(values, list):
        expected.append(str(tmp_path / "overrides.yaml"))
    assert entry["values"] == expected
    assert not entry.get("values_errors")


def test_unavailable_values_files_are_explicit_errors(tmp_path):
    chart(tmp_path, "app", "app")
    (tmp_path / "present.yaml").write_text("replicas: 2\n", encoding="utf-8")
    (tmp_path / "release.yaml").write_text(MODULE.yaml.safe_dump({
        "services": {"production": {"chart": "./app", "values": ["present.yaml", "missing.yaml", "../outside.yaml"]}},
    }), encoding="utf-8")
    _, entries = discover(tmp_path)
    entry, = [item for item in entries if item.get("instance") == "production"]
    assert entry["values"] == [str(tmp_path / "present.yaml")]
    assert len(entry["values_errors"]) == 2
    assert "missing.yaml" in entry["values_errors"][0]
    assert "../outside.yaml" in entry["values_errors"][1]


def test_configured_packaged_chart_does_not_render_again_with_defaults(tmp_path):
    source = chart(tmp_path, "source", "monitoring")
    with tarfile.open(tmp_path / "monitoring.tgz", "w:gz") as handle:
        handle.add(source, arcname="monitoring")
    shutil.rmtree(source)
    (tmp_path / "release.yaml").write_text(MODULE.yaml.safe_dump({
        "services": {"monitoring": {"chart": "./monitoring.tgz", "values": {"cluster": {"name": "production"}}}},
    }), encoding="utf-8")
    graph, entries = discover(tmp_path)
    entry, = entries
    assert entry["instance"] == "monitoring"
    assert MODULE.yaml.safe_load(Path(entry["values"][0]).read_text()) == {"cluster": {"name": "production"}}
    assert any(item.get("source_only") and item["discovery_method"] == "packaged chart" for item in graph["charts"])


def test_values_file_outside_artifact_is_rejected(tmp_path):
    artifact = tmp_path / "artifact"
    chart(artifact, "app", "app")
    (tmp_path / "private.yaml").write_text("replicas: 2\n", encoding="utf-8")
    (artifact / "release.yaml").write_text(MODULE.yaml.safe_dump({
        "services": {"production": {"chart": "./app", "values": "../private.yaml"}},
    }), encoding="utf-8")
    _, entries = discover(artifact)
    entry, = entries
    assert not entry.get("values")
    assert "../private.yaml" in entry["values_errors"][0]


@pytest.mark.skipif(not shutil.which("helm"), reason="Helm is required for the render regression")
def test_discovered_values_satisfy_required_helm_settings(tmp_path):
    app = chart(tmp_path, "app", "app")
    (app / "values.yaml").write_text("cluster: {}\n", encoding="utf-8")
    (app / "templates" / "deployment.yaml").write_text(
        'apiVersion: v1\nkind: ConfigMap\nmetadata:\n'
        '  name: {{ required "A Cluster name is required!" .Values.cluster.name | quote }}\n',
        encoding="utf-8",
    )
    (tmp_path / "production.yaml").write_text("cluster: {name: production}\n", encoding="utf-8")
    (tmp_path / "release.yaml").write_text(MODULE.yaml.safe_dump({
        "services": {"production": {"chart": "./app", "values": "production.yaml"}},
    }), encoding="utf-8")
    default_render = subprocess.run(["helm", "template", "app", str(app)], capture_output=True, text=True)
    assert default_render.returncode != 0
    assert "A Cluster name is required!" in default_render.stderr
    _, entries = discover(tmp_path)
    entry, = entries
    command = ["helm", "template", entry["release"], entry["path"]]
    for values_file in entry["values"]:
        command.extend(["-f", values_file])
    configured_render = subprocess.run(command, capture_output=True, text=True)
    assert configured_render.returncode == 0, configured_render.stderr
    assert 'name: "production"' in configured_render.stdout


def test_unrelated_urls_do_not_become_helm_artifacts(tmp_path):
    chart(tmp_path, "app", "app")
    (tmp_path / "config.yml").write_text(
        "identity:\n  claim: http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname\n"
        "links:\n  - https://example.invalid/documentation\n"
        "nested:\n  source: https://example.invalid/schema\n",
        encoding="utf-8",
    )
    graph, entries = discover(tmp_path)
    assert not any("schemas.xmlsoap.org" in str(item) or "example.invalid" in str(item)
                   for item in graph["references"] + graph["unresolved"] + entries)


def test_remote_chart_requires_explicit_helm_structure(tmp_path):
    chart(tmp_path, "app", "app")
    (tmp_path / "config.yml").write_text(
        "applications:\n"
        "  remote:\n    chart: worker\n    repository: https://charts.example.invalid/internal\n"
        "  oci:\n    chart: oci://registry.example.invalid/charts/worker\n"
        "  missing:\n    chart: oci://registry.example.invalid/charts/missing\n",
        encoding="utf-8",
    )
    graph, entries = discover(tmp_path)
    assert any(item.get("reference") == "worker" and item.get("repository") == "https://charts.example.invalid/internal" for item in graph["references"])
    assert any(item.get("reference") == "oci://registry.example.invalid/charts/worker" for item in graph["references"])
    assert any(item.get("item") == "oci://registry.example.invalid/charts/missing" for item in graph["unresolved"])
    assert any(item.get("reference") == "worker" for item in entries)


def test_cycles_are_bounded_and_plain_paths_are_not_charts(tmp_path):
    chart(tmp_path, "a", "a")
    chart(tmp_path, "b", "b")
    (tmp_path / "a" / "values.yml").write_text("opaque: ../b\nnormal: /var/lib/data\n", encoding="utf-8")
    (tmp_path / "b" / "values.yml").write_text("another: ../a\n", encoding="utf-8")
    graph, _ = discover(tmp_path)
    assert len(graph["charts"]) == 2
    assert not any(item.get("reference") == "/var/lib/data" for item in graph["references"])


def test_overlong_or_unstatable_reference_does_not_abort_discovery(tmp_path, monkeypatch):
    chart(tmp_path, "root", "root")
    (tmp_path / "values.yml").write_text(
        "bad: ./" + ("nested/" * 35) + "missing-chart\n", encoding="utf-8"
    )
    monkeypatch.setattr(MODULE, "MAX_PATH_CHARS", 4096)
    original_is_file = MODULE.Path.is_file

    def guarded_is_file(path):
        if len(str(path)) > 180:
            raise OSError(36, "Filename too long")
        return original_is_file(path)

    monkeypatch.setattr(MODULE.Path, "is_file", guarded_is_file)
    graph, _ = discover(tmp_path)
    assert any(item["chart"] == "root" for item in graph["charts"])


def test_packaged_chart_is_discovered_and_unsafe_archive_is_ignored(tmp_path):
    package_root = tmp_path / "package" / "redis"
    (package_root / "templates").mkdir(parents=True)
    (package_root / "Chart.yaml").write_text("name: redis\nversion: 1.2.3\n", encoding="utf-8")
    archive = tmp_path / "packaged" / "redis-1.2.3.tgz"
    archive.parent.mkdir()
    with tarfile.open(archive, "w:gz") as handle:
        handle.add(package_root, arcname="redis")

    unsafe = tmp_path / "packaged" / "unsafe.tgz"
    with tarfile.open(unsafe, "w:gz") as handle:
        payload = tarfile.TarInfo("../../outside/Chart.yaml")
        content = b"name: outside\nversion: 1.0.0\n"
        payload.size = len(content)
        import io
        handle.addfile(payload, io.BytesIO(content))

    graph, entries = discover(tmp_path)
    assert any(item["chart"] == "redis" and item["discovery_method"] == "packaged chart" for item in graph["charts"])
    assert not any(item.get("name") == "outside" for item in entries)


def test_oversized_archive_is_isolated_from_healthy_sibling(tmp_path, monkeypatch):
    chart(tmp_path, "healthy", "healthy")
    package_root = tmp_path / "package" / "oversized"
    package_root.mkdir(parents=True)
    (package_root / "Chart.yaml").write_text("name: oversized\nversion: 1.0.0\n", encoding="utf-8")
    (package_root / "payload").write_bytes(b"x" * 256)
    archive = tmp_path / "oversized.tgz"
    with tarfile.open(archive, "w:gz") as handle:
        handle.add(package_root, arcname="oversized")
    shutil.rmtree(tmp_path / "package")
    monkeypatch.setattr(MODULE, "MAX_ARCHIVE_EXPANDED_BYTES", 64)

    graph, entries = discover(tmp_path)

    assert any(item["chart"] == "healthy" for item in graph["charts"])
    assert not any(item.get("name") == "oversized" for item in entries)


def test_cats_helm_torture_graph_preserves_instances_and_independent_charts(tmp_path):
    generic = chart(tmp_path, "charts/generic-api", "generic-api")
    chart(tmp_path, "charts/good", "good")
    chart(tmp_path, "charts/render-failed", "render-failed")
    (tmp_path / "charts/generic-api" / "templates" / "deployment.yaml").write_text(
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\nspec:\n  template:\n    spec:\n      containers:\n      - name: api\n        image: registry.example/team/api:2.0\n", encoding="utf-8")
    (tmp_path / "values.yml").write_text(
        "applications:\n"
        "  customerApi:\n    chart: charts/generic-api\n"
        "  adminApi:\n    chart: charts/generic-api\n"
        "  internalApi:\n    chart: charts/generic-api\n"
        "  bogus:\n    chart: oci://registry.invalid/missing\n    repository: oci://registry.invalid\n"
        "  good:\n    chart: charts/good\n"
        "  failed:\n    chart: charts/render-failed\n", encoding="utf-8")
    (tmp_path / "fake-chart").mkdir()
    package_root = tmp_path / "package" / "packaged"
    (package_root / "templates").mkdir(parents=True)
    (package_root / "Chart.yaml").write_text("name: packaged\nversion: 1.0.0\n", encoding="utf-8")
    archive = tmp_path / "packaged.tgz"
    with tarfile.open(archive, "w:gz") as handle:
        handle.add(package_root, arcname="packaged")

    graph, entries = discover(tmp_path)
    instances = [item for item in entries if item.get("name") == "generic-api" and item.get("instance")]
    assert len(instances) == 3
    assert {item["instance"] for item in instances} == {"customerApi", "adminApi", "internalApi"}
    assert all(item.get("parent_chart_name") == "Root" and item.get("declared_by") == "values.yml" for item in instances)
    assert {item.get("yaml_path") for item in instances} == {
        "applications.customerApi", "applications.adminApi", "applications.internalApi"
    }
    assert any(item.get("chart") == "packaged" and item.get("discovery_method") == "packaged chart" for item in graph["charts"])
    assert any(item.get("item") == "oci://registry.invalid/missing" for item in graph["unresolved"])
    assert not any(item.get("name") == "fake-chart" for item in entries)
    assert {item.get("name") for item in entries} >= {"good", "render-failed"}


def dependency(parent: Path, name: str, repository: str, version: str = "2.41.0"):
    (parent / "Chart.yaml").write_text(
        "apiVersion: v2\nname: parent\nversion: 1.0.0\n"
        f"dependencies:\n  - name: {name}\n    version: {version}\n    repository: {repository}\n",
        encoding="utf-8",
    )


def test_vendored_library_and_application_are_edges_not_render_targets(tmp_path):
    parent = chart(tmp_path, "parent", "parent")
    library = chart(tmp_path, "parent/charts/helpers", "helpers", "2.0.0")
    (library / "Chart.yaml").write_text(
        "apiVersion: v2\nname: helpers\nversion: 2.0.0\ntype: library\n", encoding="utf-8"
    )
    chart(tmp_path, "parent/charts/worker", "worker", "3.0.0")
    (parent / "Chart.yaml").write_text(
        "apiVersion: v2\nname: parent\nversion: 1.0.0\n"
        "dependencies:\n  - name: helpers\n    version: 2.0.0\n"
        "  - name: worker\n    version: 3.0.0\n", encoding="utf-8"
    )
    graph, entries = discover(tmp_path)
    assert [item["name"] for item in entries] == ["parent"]
    children = {item["chart"]: item for item in graph["charts"] if item["chart"] != "parent"}
    assert children["helpers"]["chart_type"] == "library"
    assert children["worker"]["chart_type"] == "application"
    assert all(item["embedded_dependency"] for item in children.values())
    refs = [item for item in graph["references"] if item["discovery_method"] == "Chart.yaml dependency"]
    assert {item["reference"] for item in refs} == {"helpers", "worker"}
    assert all(item["resolution_status"] == "LOCAL_CHART" for item in refs)
    assert not graph["unresolved"]


@pytest.mark.parametrize("allow_network", ["false", "true"])
def test_missing_oci_dependency_is_parent_edge_never_standalone(tmp_path, monkeypatch, allow_network):
    monkeypatch.setenv("HELM_ALLOW_NETWORK", allow_network)
    parent = chart(tmp_path, "parent", "parent")
    dependency(parent, "helpers", "oci://registry.example.invalid/team")
    (parent / "Chart.lock").write_text(
        "dependencies:\n  - name: helpers\n    repository: oci://registry.example.invalid/team\n",
        encoding="utf-8",
    )
    graph, entries = discover(tmp_path)
    assert [item["name"] for item in entries] == ["parent"]
    refs = [item for item in graph["references"] if item["discovery_method"] == "Chart.yaml dependency"]
    assert len(refs) == 1
    assert refs[0]["reference"] == "helpers"
    assert refs[0]["chart_reference"] == "oci://registry.example.invalid/team/helpers"
    assert refs[0]["version"] == "2.41.0"
    assert not graph["unresolved"]
    assert not any(item.get("reference") == "oci://registry.example.invalid/team" for item in entries)


def test_vendored_package_is_dependency_not_independent_chart(tmp_path):
    parent = chart(tmp_path, "parent", "parent")
    dependency(parent, "helpers", "oci://registry.example.invalid/team")
    package_root = tmp_path / "staging" / "helpers"
    package_root.mkdir(parents=True)
    (package_root / "Chart.yaml").write_text(
        "apiVersion: v2\nname: helpers\nversion: 2.41.0\ntype: library\n", encoding="utf-8"
    )
    archive = parent / "charts" / "helpers-2.41.0.tgz"
    archive.parent.mkdir()
    with tarfile.open(archive, "w:gz") as handle:
        handle.add(package_root, arcname="helpers")
    shutil.rmtree(tmp_path / "staging")
    graph, entries = discover(tmp_path)
    assert [item["name"] for item in entries] == ["parent"]
    child = next(item for item in graph["charts"] if item["chart"] == "helpers")
    assert child["embedded_dependency"] and child["chart_type"] == "library"
    assert any(item.get("resolution_status") == "LOCAL_CHART" and item.get("chart_type") == "library"
               for item in graph["references"])


def test_independently_supplied_chart_stays_independent_despite_dependency_name(tmp_path):
    parent = chart(tmp_path, "parent", "parent")
    dependency(parent, "worker", "oci://registry.example.invalid/team")
    chart(tmp_path, "independent/worker", "worker", "2.41.0")
    graph, entries = discover(tmp_path)
    assert {item["name"] for item in entries} == {"parent", "worker"}
    assert any(item["reference"] == "worker" and item["resolution_status"] == "DECLARED_DEPENDENCY"
               for item in graph["references"])
    assert not any(item["chart"] == "worker" and item["embedded_dependency"] for item in graph["charts"])


def test_independent_oci_reference_is_complete_and_sibling_is_retained(tmp_path):
    parent = chart(tmp_path, "parent", "parent")
    dependency(parent, "helpers", "oci://registry.example.invalid/team")
    chart(tmp_path, "healthy", "healthy")
    (tmp_path / "catalog.yml").write_text(
        "charts:\n  dashboard:\n    chart: dashboard\n"
        "    repository: oci://registry.example.invalid/team\n    version: 5.0.0\n",
        encoding="utf-8",
    )
    graph, entries = discover(tmp_path)
    assert {"parent", "healthy", "dashboard"} <= {item["name"] for item in entries}
    dashboard = next(item for item in entries if item["name"] == "dashboard")
    assert dashboard["reference"] == "oci://registry.example.invalid/team/dashboard"
    assert dashboard["repository"] is None
    assert not any(item["name"] == "helpers" for item in entries)


def test_dependency_edge_does_not_duplicate_parent_render_or_missing_evidence(tmp_path):
    parent = chart(tmp_path, "parent", "parent")
    dependency(parent, "helpers", "oci://registry.example.invalid/team")
    chart(tmp_path, "healthy", "healthy")

    graph, entries = discover(tmp_path)

    assert [item["name"] for item in entries].count("parent") == 1
    assert [item["name"] for item in entries].count("healthy") == 1
    assert not any(item["name"] == "helpers" for item in entries)
    assert not any(item.get("item") in {"helpers", "oci://registry.example.invalid/team"}
                   for item in graph["unresolved"])


def test_chart_processing_yq_queries_do_not_use_jq_only_empty():
    scripts = SCRIPT.parent
    for name in ("scan-configurations.sh", "extract-helm-images.sh"):
        source = (scripts / name).read_text(encoding="utf-8")
        yq_lines = [line for line in source.splitlines() if "yq " in line and not line.lstrip().startswith("#")]
        assert yq_lines
        assert all("// empty" not in line for line in yq_lines)
    assert "yq -r '.name // \"\"'" in (scripts / "scan-configurations.sh").read_text(encoding="utf-8")
