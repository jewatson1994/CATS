#!/usr/bin/env python3
"""Discover a complete, bounded Helm chart graph from an artifact.

This utility deliberately does not assign meaning to one values-file schema.
It uses actual chart structure, safe local resolution, and combined YAML
signals. Rendering remains in the existing shell workers so dependency and
network policy continue to be enforced there.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tarfile
import tempfile
import urllib.parse
import zipfile

import yaml


SKIP_DIRS = {".git", ".cats-helm-graph", "results", "sboms", "trivy-results", "helm-rendered", "helm-image-rendered"}
PATH_KEYS = {"path", "location", "source", "chart", "helmchart", "chartpath", "chart_path", "localpath", "local_path", "reference", "ref", "artifact"}
CHART_KEYS = {"chart", "helmchart", "chartref", "chart_ref", "chartname", "name", "reference", "ref", "source"}
REPOSITORY_KEYS = {"repository", "repo", "repourl", "repo_url", "helmrepo", "registry", "url", "oci"}
VERSION_KEYS = {"version", "chartversion", "chart_version", "tag"}
MAX_NESTING = int(os.getenv("HELM_DISCOVERY_MAX_DEPTH", "24"))
MAX_CHARTS = int(os.getenv("HELM_DISCOVERY_MAX_CHARTS", "500"))
MAX_REFS = int(os.getenv("HELM_DISCOVERY_MAX_REFERENCES", "2000"))
# Avoid asking the host filesystem to stat paths that are already beyond the
# platform's practical path limit.  The exact limit differs by OS/filesystem;
# this conservative bound keeps malformed recursive references harmless.
MAX_PATH_CHARS = int(os.getenv("HELM_DISCOVERY_MAX_PATH_CHARS", "240"))
MAX_ARCHIVE_BYTES = int(os.getenv("HELM_DISCOVERY_MAX_ARCHIVE_BYTES", str(512 * 1024 * 1024)))
MAX_ARCHIVE_MEMBERS = int(os.getenv("HELM_DISCOVERY_MAX_ARCHIVE_MEMBERS", "10000"))
MAX_ARCHIVE_EXPANDED_BYTES = int(os.getenv("HELM_DISCOVERY_MAX_ARCHIVE_EXPANDED_BYTES", str(1024 * 1024 * 1024)))


def norm_key(value: object) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value or "").lower())


def safe_member(name: str) -> bool:
    normalized = name.replace("\\", "/")
    return (bool(normalized) and not normalized.startswith("/") and
            not re.match(r"^[A-Za-z]:/", normalized) and ".." not in normalized.split("/"))


def inside(path: Path, roots: list[Path]) -> bool:
    resolved = path.resolve()
    return any(resolved == root.resolve() or root.resolve() in resolved.parents for root in roots)


def source_files(root: Path) -> list[Path]:
    # Prune generated trees before descending into them. Filtering rglob's
    # results still walks every generated file, once for every chart.
    paths = []
    for directory, names, files in os.walk(root, followlinks=False):
        names[:] = [name for name in names if name not in SKIP_DIRS]
        for name in files:
            path = Path(directory) / name
            if name not in SKIP_DIRS and path.is_file():
                paths.append(path)
    return sorted(paths)


def read_yaml_documents(path: Path):
    try:
        text = path.read_text(encoding="utf-8-sig")
        documents = list(yaml.safe_load_all(text))
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return
    for document_index, document in enumerate(documents):
        if document is not None:
            yield document_index, document


def chart_meta(chart_path: Path) -> tuple[str, str, str]:
    try:
        data = yaml.safe_load((chart_path / "Chart.yaml").read_text(encoding="utf-8-sig")) or {}
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        data = {}
    return (str(data.get("name") or chart_path.name), str(data.get("version") or ""),
            str(data.get("type") or "application"))


def helm_reference(name: str, repository: str | None) -> str:
    """OCI repository is a namespace; Helm pulls the named chart within it."""
    if repository and repository.startswith("oci://") and not name.startswith("oci://"):
        return repository.rstrip("/") + "/" + name.lstrip("/")
    return name


def chart_identity(source: str, *declaration) -> str:
    # A CI runner can move the prepared tree. Identify the chart instance by
    # its source and declaration, independently of mutable render inputs.
    material = json.dumps((source, *declaration), ensure_ascii=True)
    return hashlib.sha256(material.encode()).hexdigest()[:24]


def canonical_source(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return str(path.resolve())


def path_value(value: str, source: Path, roots: list[Path], extraction_root: Path, *, values_file: bool = False) -> tuple[Path | None, str]:
    value = value.strip().strip("\"'")
    if not value or len(value) > 1024 or value.startswith(("{{", "$", "#")):
        return None, ""
    parsed = urllib.parse.urlparse(value)
    if parsed.scheme in {"http", "https", "oci"}:
        return None, value
    candidates = []
    raw = Path(value)
    if raw.is_absolute():
        candidates.append(raw)
    else:
        candidates.extend((source.parent / raw, roots[0] / raw))
    for candidate in candidates:
        try:
            if len(str(candidate)) > MAX_PATH_CHARS:
                continue
            resolved = candidate.resolve()
            if len(str(resolved)) > MAX_PATH_CHARS:
                continue
            if not inside(resolved, roots + [extraction_root]):
                continue
            if values_file:
                if resolved.is_file():
                    return resolved, value
            elif ((resolved / "Chart.yaml").is_file() or
                    (resolved.is_file() and resolved.name.lower().endswith((".tgz", ".tar.gz", ".zip")))):
                return resolved, value
        except (OSError, RuntimeError):
            # A broken symlink, symlink loop, or overlong candidate is simply
            # an unresolved reference. Discovery must continue for siblings.
            continue
    return None, value


def extract_package(package: Path, extraction_root: Path, roots: list[Path]) -> Path | None:
    try:
        if not package.is_file() or package.stat().st_size > MAX_ARCHIVE_BYTES:
            return None
        digest_hash = hashlib.sha256()
        with package.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest_hash.update(chunk)
        digest = digest_hash.hexdigest()[:24]
    except OSError:
        return None
    destination = extraction_root / digest
    if not destination.exists():
        destination.mkdir(parents=True, exist_ok=True)
        try:
            if package.suffix.lower() == ".zip":
                with zipfile.ZipFile(package) as archive:
                    members = archive.infolist()
                    if (len(members) > MAX_ARCHIVE_MEMBERS or
                            sum(item.file_size for item in members) > MAX_ARCHIVE_EXPANDED_BYTES or
                            any(not safe_member(item.filename) or stat.S_ISLNK((item.external_attr >> 16) & 0o170000)
                                for item in members)):
                        raise ValueError("unsafe chart archive path")
                    archive.extractall(destination)
            else:
                with tarfile.open(package, mode="r:*") as archive:
                    members = archive.getmembers()
                    if (len(members) > MAX_ARCHIVE_MEMBERS or
                            sum(item.size for item in members) > MAX_ARCHIVE_EXPANDED_BYTES or
                            any(not safe_member(item.name) or item.issym() or item.islnk() for item in members)):
                        raise ValueError("unsafe chart archive path")
                    # Members have already passed traversal and link checks.
                    # Use the safer extraction filter where available while
                    # retaining compatibility with older scanner runtimes.
                    try:
                        archive.extractall(destination, filter="data")
                    except TypeError:
                        archive.extractall(destination)
        except (OSError, ValueError, tarfile.TarError, zipfile.BadZipFile):
            shutil.rmtree(destination, ignore_errors=True)
            return None
    charts = sorted(destination.rglob("Chart.yaml"))
    return charts[0].parent if charts else None


def mapping_values(node: object, path: str = "") -> tuple[object | None, str | None, dict]:
    """Return the first useful chart reference and its render context."""
    if not isinstance(node, dict):
        return None, None, {}
    lower = {norm_key(key): value for key, value in node.items()}
    reference = None
    for key, value in node.items():
        key_norm = norm_key(key)
        if key_norm in PATH_KEYS | CHART_KEYS and isinstance(value, str):
            # Generic ``source``, ``reference`` and ``url`` fields are common
            # outside Helm. Remote values need an explicit chart field or a
            # chart/repository pair before they become chart evidence.
            remote = value.startswith(("oci://", "http://", "https://"))
            explicit_chart = key_norm in {"chart", "helmchart", "chartref", "chartname", "chartpath"}
            if (remote and explicit_chart) or (not remote and (value.startswith(("./", "../", "/")) or "/" in value or value.endswith((".tgz", ".tar.gz", ".zip")))):
                reference = value
                break
    # A generic ``name`` plus ``url`` is common for non-Helm resources.
    # Treat only an explicitly named repository field as chart context.
    explicit_repo_keys = {"repository", "repo", "repourl", "helmrepo"}
    repo = next((value for key, value in lower.items() if key in explicit_repo_keys and isinstance(value, str)), None)
    if reference is None and repo:
        reference = next((value for key, value in lower.items() if key in CHART_KEYS and isinstance(value, str)), None)
    if reference is None:
        return None, None, {}
    context: dict = {}
    for context_key, aliases in (("values", {"valuesfile", "valuesfiles", "values"}), ("release", {"release", "releasename"}),
                                 ("namespace", {"namespace", "ns"}), ("version", VERSION_KEYS), ("repository", REPOSITORY_KEYS), ("set", {"set", "setvalues"})):
        value = next((value for key, value in lower.items() if key in aliases), None)
        if value is not None:
            context[context_key] = value
    for context_key, aliases in (("alias", {"alias"}), ("condition", {"condition"}), ("tags", {"tags"}),
                                 ("include_crds", {"includecrds", "include_crd"}), ("dependency_mode", {"dependencymode"}),
                                 ("framework", {"framework"})):
        value = next((value for key, value in lower.items() if key in aliases), None)
        if value is not None:
            context[context_key] = value
    if "values" not in context:
        for key, value in node.items():
            key_norm = norm_key(key)
            if isinstance(value, dict) and any(token in key_norm for token in ("value", "config", "override", "setting")):
                context["values"] = value
                break
    return reference, repo, context


def walk_references(node: object, source: Path, root: Path, roots: list[Path], extraction_root: Path, yaml_path: str = "", depth: int = 0):
    if depth > MAX_NESTING:
        return
    if isinstance(node, dict):
        reference, repo, context = mapping_values(node, yaml_path)
        if reference:
            resolved, raw = path_value(str(reference), source, roots, extraction_root)
            instance = yaml_path.rsplit(".", 1)[-1] if yaml_path else ""
            yield {"reference": raw, "resolved": resolved, "repository": repo, "context": context, "yaml_path": yaml_path, "instance": instance}
        for key, value in node.items():
            # The mapping itself is the occurrence.  Do not emit a second
            # scalar occurrence for its chart/path field.
            if reference is not None and value == reference:
                continue
            child_path = f"{yaml_path}.{key}" if yaml_path else str(key)
            yield from walk_references(value, source, root, roots, extraction_root, child_path, depth + 1)
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from walk_references(value, source, root, roots, extraction_root, f"{yaml_path}[{index}]", depth + 1)
    elif isinstance(node, str):
        resolved, raw = path_value(node, source, roots, extraction_root)
        # A local path that resolves to Chart.yaml is high-confidence even
        # when its YAML key is arbitrary.  Keep scalar references source-level
        # occurrences (no logical instance) so data paths do not create
        # synthetic chart instances during cycle traversal.
        if resolved:
            yield {"reference": raw, "resolved": resolved, "context": {}, "yaml_path": yaml_path, "instance": ""}


def build_render_entries(charts, references, *, root, roots, graph_root, extraction_root):
    """Translate discovered chart instances and remote references into render inputs."""

    def apply_context(entry: dict, context: dict, source_path: str | None) -> None:
        context = context if isinstance(context, dict) else {}
        entry["context"] = context
        values = context.get("values")
        if isinstance(values, dict):
            inline_dir = graph_root / "inline-values"
            inline_dir.mkdir(parents=True, exist_ok=True)
            inline_path = inline_dir / f"{entry['chart_id']}.yaml"
            inline_path.write_text(yaml.safe_dump(values, sort_keys=False), encoding="utf-8")
            entry["values"] = [str(inline_path)]
        elif isinstance(values, (str, list)):
            resolved_values = []
            values_errors = []
            for value in [values] if isinstance(values, str) else values:
                if isinstance(value, str):
                    values_path, _ = path_value(
                        value, Path(source_path or root), roots, extraction_root, values_file=True
                    )
                    if values_path:
                        resolved_values.append(str(values_path))
                    else:
                        values_errors.append(f"Values file not found inside the uploaded artifact: {value}")
                else:
                    values_errors.append("Values file references must be strings")
            if resolved_values:
                entry["values"] = resolved_values
            if values_errors:
                entry["values_errors"] = values_errors
        if isinstance(context.get("release"), str):
            entry["release"] = context["release"]
        if isinstance(context.get("namespace"), str):
            entry["namespace"] = context["namespace"]
        if context.get("set") is not None:
            entry["set"] = context["set"]
        for key in ("alias", "condition", "tags", "include_crds", "dependency_mode", "framework"):
            if context.get(key) is not None:
                entry[key] = context[key]

    entries = []
    for chart in charts.values():
        if chart.get("embedded_dependency") or chart.get("chart_type") == "library":
            continue
        if chart.get("source_only"):
            continue
        entry = {
            "path": chart["path"],
            "name": chart["chart"],
            "instance": chart.get("instance") or "",
            "release": chart["chart"],
            "version": chart.get("version"),
            "chart_type": chart.get("chart_type", "application"),
            "declared_by": chart.get("discovery_source_file") or "filesystem",
            "declared_enabled": "unknown",
            "chart_id": chart["chart_id"],
            "parent_chart": chart.get("parent"),
            "parent_chart_name": chart.get("parent_chart_name") or "Root",
            "discovery_method": chart.get("discovery_method"),
            "discovery_source_file": chart.get("discovery_source_file"),
            "yaml_path": chart.get("yaml_path"),
            "reference": chart.get("reference"),
            "confidence": chart.get("confidence"),
            "context": chart.get("context") or {},
        }
        apply_context(entry, chart.get("context") or {}, chart.get("discovery_source_path"))
        entries.append(entry)

    # External references remain render candidates, but the shell workers
    # enforce HELM_ALLOW_NETWORK and configured repository/OCI access.
    known_remote = {
        (
            item.get("reference"),
            item.get("repository"),
            item.get("version"),
            item.get("instance"),
            json.dumps(item.get("context") or {}, sort_keys=True, default=str),
        )
        for item in entries
        if item.get("reference")
    }
    for reference in references:
        raw = str(reference.get("reference") or "")
        repository = reference.get("repository")
        if reference.get("resolution_status") == "LOCAL_CHART" or not raw:
            continue
        if reference.get("discovery_method") == "Chart.yaml dependency":
            continue
        if not (repository or raw.startswith("oci://")):
            continue
        context_key = json.dumps(reference.get("context") or {}, sort_keys=True, default=str)
        key = (raw, repository, reference.get("version"), reference.get("instance"), context_key)
        if key in known_remote:
            continue
        known_remote.add(key)
        complete_reference = helm_reference(raw, repository)
        entry = {
            "name": Path(raw.rstrip("/")).name or raw,
            "instance": reference.get("instance") or "",
            "reference": complete_reference,
            "repository": None if repository and repository.startswith("oci://") else repository,
            "source_repository": repository,
            "version": reference.get("version"),
            "declared_by": reference.get("source_file"),
            "declared_enabled": "unknown",
            "chart_id": chart_identity(
                complete_reference, reference.get("source_file"), reference.get("document_index"), reference.get("yaml_path")
            ),
            "parent_chart": reference.get("parent_chart"),
            "parent_chart_name": reference.get("parent_chart_name") or "Root",
            "discovery_method": reference.get("discovery_method"),
            "discovery_source_file": reference.get("source_file"),
            "yaml_path": reference.get("yaml_path"),
            "confidence": reference.get("confidence", "MEDIUM"),
            "graph_discovery": True,
        }
        apply_context(entry, reference.get("context") or {}, reference.get("source_path"))
        entries.append(entry)

    return entries


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=".")
    parser.add_argument("--output", required=True)
    parser.add_argument("--entries", required=True)
    args = parser.parse_args()
    root = Path(args.root).resolve()
    output = Path(args.output).resolve()
    entries_path = Path(args.entries).resolve()
    graph_root = output.parent / ".cats-helm-graph"
    extraction_root = graph_root / "packages"
    extraction_root.mkdir(parents=True, exist_ok=True)
    roots = [root]

    charts: dict[tuple[str, str], dict] = {}
    file_inventories = {root: source_files(root)}
    chart_paths = sorted(
        {
            path.parent.resolve()
            for path in file_inventories[root]
            if path.name == "Chart.yaml" and inside(path, roots)
        }
    )
    for chart_path in chart_paths:
        name, version, chart_type = chart_meta(chart_path)
        chart_id = chart_identity(canonical_source(chart_path, root))
        charts[(str(chart_path), json.dumps({"context": {}, "instance": ""}, sort_keys=True))] = {
            "chart_id": chart_id,
            "chart": name,
            "instance": "",
            "version": version,
            "path": str(chart_path),
            "source": canonical_source(chart_path, root),
            "parent": None,
            "discovery_method": "filesystem",
            "discovery_source_file": None,
            "yaml_path": None,
            "discovery_source_path": None,
            "reference": None,
            "confidence": "HIGH",
            "resolution": "LOCAL_CHART",
            "status": "Discovered",
            "embedded_dependency": False,
            "chart_type": chart_type,
            "context": {},
        }

    # Packaged charts are first-class artifact inputs even when no YAML file
    # happens to point at them. Extraction is content-addressed and guarded by
    # the archive path/symlink checks in ``extract_package``.
    package_paths = sorted(
        {
            path.resolve()
            for path in file_inventories[root]
            if path.name.endswith((".tgz", ".tar.gz", ".zip"))
        }
    )
    for package_path in package_paths:
        packaged_chart = extract_package(package_path, extraction_root, roots)
        if not packaged_chart or not (packaged_chart / "Chart.yaml").is_file():
            continue
        name, version, chart_type = chart_meta(packaged_chart)
        key = (str(packaged_chart), json.dumps({"context": {}, "instance": ""}, sort_keys=True))
        if key in charts:
            continue
        vendored_parent = max(
            (item for item in charts.values() if (Path(item["path"]) / "charts") in package_path.parents),
            key=lambda item: len(Path(item["path"]).parts),
            default=None,
        )
        charts[key] = {
            "chart_id": chart_identity(canonical_source(package_path, root)),
            "chart": name,
            "instance": "",
            "version": version,
            "path": str(packaged_chart),
            "source": canonical_source(package_path, root),
            "discovery_method": "packaged chart",
            "discovery_source_file": canonical_source(package_path, root),
            "discovery_source_path": str(package_path),
            "yaml_path": None,
            "reference": package_path.name,
            "confidence": "HIGH",
            "resolution": "LOCAL_CHART",
            "status": "Discovered",
            "embedded_dependency": bool(vendored_parent),
            "chart_type": chart_type,
            "parent": vendored_parent["chart_id"] if vendored_parent else None,
            "parent_chart_name": vendored_parent["chart"] if vendored_parent else None,
            "context": {},
        }

    # Establish structural parentage before following references. A standard
    # vendored child is represented in the graph but is not independently
    # rendered because the parent Helm render already contains it.
    for chart in charts.values():
        chart_path = Path(chart["path"])
        ancestors = [
            candidate
            for candidate in charts.values()
            if candidate is not chart
            and chart_path.parent != chart_path
            and Path(candidate["path"]) in chart_path.parents
        ]
        if ancestors:
            parent = max(ancestors, key=lambda item: len(Path(item["path"]).parts))
            chart["parent"] = parent["chart_id"]
            chart["parent_chart_name"] = parent["chart"]
            chart["embedded_dependency"] = (Path(parent["path"]) / "charts") in chart_path.parents

    owners_by_path = {}
    for chart in charts.values():
        owners_by_path.setdefault(Path(chart["path"]).resolve(), chart)

    def source_owner(resolved_file: Path):
        # A values file outside a chart is an artifact-level/root occurrence.
        # It must never inherit whichever top-level chart happened to be
        # traversed first. Walk ancestors instead of resolving every chart for
        # every document; the nearest chart owns the source.
        return next(
            (
                owners_by_path[path]
                for path in (resolved_file, *resolved_file.parents)
                if path in owners_by_path
            ),
            None,
        )

    def document_sources(document_roots: list[Path]):
        for document_root in document_roots:
            if document_root not in file_inventories:
                file_inventories[document_root] = source_files(document_root)
            for path in file_inventories[document_root]:
                if path.suffix.lower() in {".yaml", ".yml"} and path.name not in {
                    "Chart.yaml",
                    "Chart.lock",
                }:
                    yield path

    references: list[dict] = []
    unresolved: list[dict] = []
    queue = list(charts.values())
    visited_sources: set[tuple[str, str]] = set()
    processed_documents: set[tuple[str, int]] = set()
    processed_files: set[Path] = set()
    while queue and len(charts) < MAX_CHARTS and len(references) < MAX_REFS:
        chart = queue.pop(0)
        chart_path = Path(chart["path"])
        instance_key = (
            str(chart_path),
            json.dumps(
                {"context": chart.get("context") or {}, "instance": chart.get("instance") or ""},
                sort_keys=True,
                default=str,
            ),
        )
        if instance_key in visited_sources:
            continue
        visited_sources.add(instance_key)
        chart_yaml = chart_path / "Chart.yaml"
        # Standard dependency declarations are always high confidence.
        try:
            chart_data = yaml.safe_load(chart_yaml.read_text(encoding="utf-8-sig")) or {}
        except (OSError, UnicodeDecodeError, yaml.YAMLError):
            chart_data = {}
        for dependency in (
            chart_data.get("dependencies", []) if isinstance(chart_data.get("dependencies"), list) else []
        ):
            if isinstance(dependency, dict) and dependency.get("name"):
                references.append(
                    {
                        "parent_chart": chart["chart_id"],
                        "reference": dependency.get("name"),
                        "repository": dependency.get("repository"),
                        "chart_reference": helm_reference(
                            str(dependency.get("name")), dependency.get("repository")
                        ),
                        "version": dependency.get("version"),
                        "discovery_method": "Chart.yaml dependency",
                        "source_file": canonical_source(chart_yaml, root),
                        "source_path": str(chart_yaml.resolve()),
                        "yaml_path": "dependencies",
                        "context": {},
                        "confidence": "HIGH",
                        "resolution_status": "DECLARED_DEPENDENCY",
                    }
                )
        document_roots = [root if chart.get("parent") is None else chart_path]
        # Deployment declarations alongside archives supply their instance
        # values. Also inspect the extracted chart, excluded from root walks.
        if chart.get("discovery_method") == "packaged chart" and chart_path not in document_roots:
            document_roots.append(chart_path)
        for source_file in document_sources(document_roots):
            resolved_source = source_file.resolve()
            if resolved_source in processed_files:
                continue
            owner = source_owner(resolved_source)
            if owner and Path(owner["path"]) != chart_path:
                continue
            # Ownership and deduplication must precede parsing: a large input
            # may contain many independent charts and large CRD documents.
            deferred_documents = False
            for document_index, document in read_yaml_documents(source_file):
                owner = source_owner(resolved_source)
                if owner and Path(owner["path"]) != chart_path:
                    deferred_documents = True
                    continue
                document_key = (str(resolved_source), document_index)
                if document_key in processed_documents:
                    continue
                processed_documents.add(document_key)
                for candidate in walk_references(document, source_file, root, roots, extraction_root):
                    raw = str(candidate.get("reference") or "")
                    resolved = candidate.get("resolved")
                    relationship_parent = chart["chart_id"] if owner else None
                    ref_entry = {
                        "parent_chart": relationship_parent,
                        "parent_chart_name": chart.get("chart") if owner else "Root",
                        "instance": candidate.get("instance") or "",
                        "reference": raw,
                        "repository": candidate.get("repository"),
                        "version": (candidate.get("context") or {}).get("version"),
                        "discovery_method": "recursive YAML reference",
                        "source_file": canonical_source(source_file, root),
                        "document_index": document_index,
                        "yaml_path": candidate.get("yaml_path") or "—",
                        "source_path": str(source_file.resolve()),
                        "context": candidate.get("context") or {},
                        "confidence": "MEDIUM",
                        "resolution_status": "UNRESOLVED",
                    }
                    if resolved:
                        ref_entry["confidence"] = "HIGH"
                    elif raw.startswith("oci://"):
                        ref_entry["confidence"] = "HIGH"
                    elif candidate.get("repository") and raw:
                        ref_entry["confidence"] = "MEDIUM"
                    elif raw.startswith(("http://", "https://")):
                        # A bare URL is evidence, but is never an automatic
                        # render candidate without an explicitly configured repo.
                        ref_entry["confidence"] = "LOW"
                    else:
                        continue
                    references.append(ref_entry)
                    child_path = resolved
                    if child_path and child_path.is_file():
                        child_path = extract_package(child_path, extraction_root, roots)
                    if child_path and child_path.is_dir() and (child_path / "Chart.yaml").is_file():
                        child_name, child_version, child_type = chart_meta(child_path)
                        context = candidate.get("context") or {}
                        instance = str(candidate.get("instance") or "")
                        key = (
                            str(child_path),
                            json.dumps(
                                {"context": context, "instance": instance}, sort_keys=True, default=str
                            ),
                        )
                        if key not in charts and len(charts) < MAX_CHARTS:
                            child_id = chart_identity(
                                canonical_source(child_path, root), ref_entry["source_file"],
                                document_index, ref_entry["yaml_path"]
                            )
                            embedded = bool(
                                relationship_parent and (chart_path / "charts") in child_path.parents
                            )
                            charts[key] = {
                                "chart_id": child_id,
                                "chart": child_name,
                                "instance": instance,
                                "version": child_version,
                                "path": str(child_path),
                                "source": canonical_source(child_path, root),
                                "parent": relationship_parent,
                                "parent_chart_name": chart.get("chart") if relationship_parent else "Root",
                                "discovery_method": ref_entry["discovery_method"],
                                "discovery_source_file": ref_entry["source_file"],
                                "discovery_source_path": str(source_file.resolve()),
                                "yaml_path": ref_entry["yaml_path"],
                                "reference": raw,
                                "confidence": ref_entry["confidence"],
                                "resolution": "LOCAL_CHART",
                                "status": "Discovered",
                                "embedded_dependency": embedded,
                                "chart_type": child_type,
                                "context": context,
                            }
                            owners_by_path.setdefault(child_path.resolve(), charts[key])
                            queue.append(charts[key])
                        ref_entry.update(
                            resolution_status="LOCAL_CHART",
                            resolved_path=str(child_path),
                            chart_name=child_name,
                            chart_version=child_version,
                        )
                    elif raw.startswith(("oci://", "http://", "https://")) or candidate.get("repository"):
                        unresolved.append(
                            {
                                "type": "Helm Chart",
                                "item": raw,
                                "reason": "External chart resolution is controlled by configured Helm/OCI access and was not available during discovery.",
                                "source_file": ref_entry["source_file"],
                                "yaml_path": ref_entry["yaml_path"],
                                "repository": ref_entry.get("repository"),
                                "version": ref_entry.get("version"),
                                "parent_chart": relationship_parent,
                                "instance": ref_entry.get("instance") or "",
                            }
                        )
                    else:
                        unresolved.append(
                            {
                                "type": "Helm Chart",
                                "item": raw,
                                "reason": "Referenced path did not resolve to a chart inside the uploaded artifact.",
                                "source_file": ref_entry["source_file"],
                                "yaml_path": ref_entry["yaml_path"],
                                "repository": ref_entry.get("repository"),
                                "version": ref_entry.get("version"),
                                "parent_chart": relationship_parent,
                                "instance": ref_entry.get("instance") or "",
                            }
                        )
            # Empty/malformed sources are also attempted only once. If a
            # reference introduced a nearer owner mid-file, leave remaining
            # documents available for that chart's turn.
            if not deferred_documents:
                processed_files.add(resolved_source)

    # Resolve the local portion of standard dependency declarations after the
    # recursive walk. Vendored directories are already in ``charts``; this
    # also marks an exact packaged dependency when it was discovered above.
    chart_by_id = {item["chart_id"]: item for item in charts.values()}
    # A filesystem or packaged chart can be the source for explicit instances. Keep
    # that source in the graph inventory, but do not emit an uninstantiated
    # render entry alongside the instance entries.
    instantiated_paths = {item.get("path") for item in charts.values() if item.get("instance")}
    for item in charts.values():
        item["source_only"] = bool(
            not item.get("instance")
            and item.get("path") in instantiated_paths
            and item.get("discovery_method") in {"filesystem", "packaged chart"}
        )
    for reference in references:
        if reference.get("discovery_method") != "Chart.yaml dependency":
            continue
        parent = chart_by_id.get(reference.get("parent_chart"))
        if not parent:
            continue
        dependency_name = str(reference.get("reference") or "")
        candidates = [
            item
            for item in charts.values()
            if item.get("chart") == dependency_name
            and (Path(parent["path"]) / "charts") in Path(item["path"]).parents
            and (not reference.get("version") or item.get("version") == reference.get("version"))
        ]
        if not candidates:
            candidates = [
                item
                for item in charts.values()
                if item.get("chart") == dependency_name
                and item.get("discovery_method") == "packaged chart"
                and item.get("parent") == parent["chart_id"]
                and item.get("embedded_dependency")
                and (not reference.get("version") or item.get("version") == reference.get("version"))
            ]
        if candidates:
            child = min(candidates, key=lambda item: len(Path(item["path"]).parts))
            if child.get("parent") is None:
                child["parent"] = parent["chart_id"]
                child["parent_chart_name"] = parent.get("chart")
                package_source = Path(child.get("discovery_source_path") or "")
                child["embedded_dependency"] = (
                    package_source.parent.name == "charts"
                    and Path(parent["path"]).resolve() in package_source.resolve().parents
                )
            reference.update(
                resolution_status="LOCAL_CHART",
                resolved_path=child["path"],
                chart_name=child.get("chart"),
                chart_version=child.get("version"),
                chart_type=child.get("chart_type"),
            )
        else:
            # The parent Helm render decides whether this dependency is
            # available (including an allowed dependency build). Reporting it
            # here would create stale/duplicate missing evidence after a
            # successful download.
            reference["chart_reference"] = helm_reference(dependency_name, reference.get("repository"))

    # Keep a bounded, stable set of references even when a map and its scalar
    # child both expose the same chart signal.
    reference_keys = set()
    stable_references = []
    for reference in references:
        key = (
            reference.get("parent_chart"),
            reference.get("reference"),
            reference.get("repository"),
            reference.get("version"),
            reference.get("source_file"),
            reference.get("document_index"),
            reference.get("yaml_path"),
        )
        if key in reference_keys:
            continue
        reference_keys.add(key)
        stable_references.append(reference)
    references = stable_references

    entries = build_render_entries(
        charts, references, root=root, roots=roots, graph_root=graph_root, extraction_root=extraction_root
    )

    warnings = []
    if len(charts) >= MAX_CHARTS:
        warnings.append(
            {
                "type": "Helm Discovery",
                "item": "chart limit",
                "reason": f"Discovery limit {MAX_CHARTS} reached",
            }
        )
    if len(references) >= MAX_REFS:
        warnings.append(
            {
                "type": "Helm Discovery",
                "item": "reference limit",
                "reason": f"Discovery limit {MAX_REFS} references reached",
            }
        )
    graph = {
        "schema_version": "1.0",
        "root": str(root),
        "charts": [{k: v for k, v in row.items() if k != "context"} for row in charts.values()],
        "references": [{k: v for k, v in row.items() if k != "context"} for row in references],
        "unresolved": unresolved,
        "warnings": warnings,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(graph, indent=2), encoding="utf-8")
    entries_path.parent.mkdir(parents=True, exist_ok=True)
    entries_path.write_text(
        "\n".join(json.dumps(entry) for entry in entries) + ("\n" if entries else ""), encoding="utf-8"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
