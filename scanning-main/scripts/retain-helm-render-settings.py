#!/usr/bin/env python3
"""Retain exact Helm inputs per rendered instance for candidate verification."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path


for location in (Path(__file__).resolve().parents[2] / "portal", Path("/app")):
    if (location / "app" / "helm_coverage.py").is_file():
        sys.path.insert(0, str(location))
        break

from app.helm_assessment_rules import public_boolean_setting
from app.helm_coverage import record_handoff


def retain(root: Path, overview: Path, sbom_receipts: Path | None = None) -> None:
    root = root.resolve()
    retained = root / "charts"

    def relative(value):
        path = Path(str(value))
        if not path.is_absolute():
            path = root / path
        path = path.resolve()
        # An unavailable acquisition directory must not accidentally match a
        # different retained chart. Verification rejects this explicit path.
        if not path.is_relative_to(retained):
            return "__unretained__/" + path.name
        return path.relative_to(retained).as_posix()

    settings, seen, assessments = [], set(), {}
    def record(item):
        key = (item.get("root_id"), item["chart_instance_id"])
        previous = assessments.get(key)
        if previous and previous != item:
            rank = {"complete": 0, "partial": 1, "unsuccessful": 2}
            weaker = max((previous, item), key=lambda row: rank[row["coverage"]])
            # Independently rendered phases must agree on what is being scanned.
            for_comparison = ("chart_identity", "images", "overrides", "private_operator_values", "synthetic_paths")
            if any(previous.get(field) != item.get(field) for field in for_comparison):
                weaker = dict(weaker, complete=False, coverage="partial" if weaker["coverage"] == "complete" else weaker["coverage"],
                              warnings=sorted(set(weaker["warnings"]) | {"assessment_changed_between_phases"}))
            item = weaker
        assessments[key] = item

    discovery = os.environ.get("CATS_HELM_DISCOVERY_ASSESSMENTS")
    if discovery:
        for item in json.loads(Path(discovery).read_text(encoding="utf-8")):
            record(item)
    for directory in (root / "helm-image-rendered", root / "helm-rendered"):
        for sidecar in sorted(directory.glob("*.assessment.json")):
            record(json.loads(sidecar.read_text(encoding="utf-8")))
        for metadata in sorted(directory.glob("*.chart.json")):
            item = json.loads(metadata.read_text(encoding="utf-8"))
            if not item.get("render_chart_root"):
                continue
            overrides = item.get("set") or []
            if isinstance(overrides, dict):
                def text(value):
                    return json.dumps(value, separators=(",", ":")) if not isinstance(value, str) else value
                overrides = [f"{key}={text(value)}" for key, value in overrides.items()]
            value_files = [relative(value) for value in item.get("values") or []]
            if (not all(map(public_boolean_setting, overrides)) or
                    any(path.startswith("__unretained__/") for path in value_files)):
                continue
            entry = {"chart_root": relative(item["render_chart_root"]),
                     "release": item["release"], "namespace": item["namespace"],
                     "values": value_files,
                     "set": overrides, "include_crds": item.get("include_crds", True)}
            identity = json.dumps(entry, sort_keys=True)
            if identity not in seen:
                seen.add(identity)
                settings.append(entry)
    value = json.loads(overview.read_text(encoding="utf-8"))
    graph = root / os.environ.get("HELM_GRAPH_OUTPUT", ".cats-helm-graph.json")
    if graph.is_file():
        for chart in json.loads(graph.read_text(encoding="utf-8")).get("charts", []):
            key = chart.get("chart_id")
            if key and (None, key) not in assessments and not chart.get("embedded_dependency") and not chart.get("source_only") and chart.get("chart_type") != "library":
                record(dict(chart=chart.get("chart") or "Helm chart", chart_instance_id=key, status="static",
                            complete=False, coverage="unsuccessful", warnings=["assessment_unavailable"],
                            dependencies=[], synthetic_paths=[], images=[]))
    records = list(assessments.values())
    value["helm_assessments"] = records
    if records:
        if sbom_receipts is not None:
            images = json.loads(sbom_receipts.read_bytes())
        else:
            extractor = Path(__file__).with_name("extract-sbom-components.py")
            result = subprocess.run([sys.executable, str(extractor), str(root / "sboms"), "-", "--images-only"],
                                    check=True, stdout=subprocess.PIPE)
            images = json.loads(result.stdout)
        record_handoff(value, images)
    (root / "helm-assessments.json").write_text(json.dumps(records), encoding="utf-8")
    value.pop("helm_render_settings", None)
    if settings:
        value["helm_render_settings"] = settings
    overview.write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    retain(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]) if len(sys.argv) > 3 else None)
