"""Authoritative coverage checks shared by ingestion, review, and release."""

from .rendering import HELM_MESSAGES


def exact_render(row):
    return (isinstance(row, dict) and row.get("status") == "exact"
            and row.get("coverage") == "complete" and row.get("complete") is True
            and not row.get("synthetic_paths") and not row.get("unscanned_images"))


def assessments(overview):
    if not isinstance(overview, dict) or "helm_assessments" not in overview:
        return []
    rows = overview["helm_assessments"]
    return [r if isinstance(r, dict) else {} for r in rows] if isinstance(rows, list) else [{}]


def admitted_assessments(job):
    """Return the server-side chart inventory frozen at scan admission."""
    for key in ("definition_context", "topic_intake"):
        context = job.get(key)
        if isinstance(context, dict) and context.get("helm_assessments"):
            return [dict(row) for row in assessments(context)]
    return []


def bind_job_handoff(overview, job, sbom_images):
    rows = admitted_assessments(job)
    if rows:
        overview["helm_assessments"] = rows
    if job.get("helm_assessment_required") and not assessments(overview):
        overview["helm_assessments"] = [dict(
            chart="Submitted Helm chart", status="static", coverage="unsuccessful", complete=False,
            images=[], warnings=["assessment_unavailable"],
        )]
    record_handoff(overview, sbom_images)


def record_handoff(overview, sbom_images):
    """Compare references with SBOM generation receipts, including zero-package images."""
    scanned = set(sbom_images)
    for row in assessments(overview):
        images = row.get("images")
        if not isinstance(images, list) or any(not isinstance(image, dict)
                or not isinstance(image.get("reference"), str) for image in images):
            row.update(complete=False, coverage="partial")
            continue
        missing = sorted({image["reference"] for image in images} - scanned)
        if missing:
            row.update(unscanned_images=missing, coverage="partial", complete=False)


def public_assessments(overview):
    """Expose only renderer provenance fields, without values, stdout or stderr."""
    result = []
    for row in assessments(overview):
        identity = row.get("chart_identity") or row.get("chart")
        identity = identity if isinstance(identity, dict) else {}
        chart = row.get("chart")
        item = dict(chart=chart if isinstance(chart, str) else identity.get("name", ""),
                    chart_identity={k: identity[k] for k in ("name", "version", "digest", "digest_kind")
                                    if isinstance(identity.get(k), str)},
                    status=row.get("status") if row.get("status") in ("exact", "assessment") else "static",
                    coverage="complete" if exact_render(row) else
                    "unsuccessful" if row.get("coverage") == "unsuccessful" else "partial",
                    private_operator_values=row.get("private_operator_values") is True)
        if isinstance(row.get("chart_instance_id"), str):
            item["chart_instance_id"] = row["chart_instance_id"]
        for key in ("warnings", "synthetic_paths", "unscanned_images"):
            item[key] = [v for v in row[key] if isinstance(v, str)] if isinstance(row.get(key), list) else []
        images = row.get("images")
        item["images"] = [{k: image.get(k, "") for k in ("reference", "source", "path")
                           if isinstance(image.get(k, ""), str)} for image in images if isinstance(image, dict)
                          ] if isinstance(images, list) else []
        diagnostics = row.get("diagnostics")
        item["diagnostics"] = []
        for entry in diagnostics if isinstance(diagnostics, list) else []:
            if isinstance(entry, dict):
                location = {k: entry[k] for k in ("reason", "template") if isinstance(entry.get(k), str)}
                if isinstance(entry.get("message"), str) and entry["message"] in HELM_MESSAGES:
                    location["message"] = entry["message"]
                if isinstance(entry.get("line"), int):
                    location["line"] = entry["line"]
                if isinstance(entry.get("value_paths"), list):
                    location["value_paths"] = [v for v in entry["value_paths"] if isinstance(v, str)]
                item["diagnostics"].append(location)
        overrides = row.get("overrides")
        layers = overrides.get("layers") if isinstance(overrides, dict) else None
        item["layers"] = []
        for layer in layers if isinstance(layers, list) else []:
            if not isinstance(layer, dict) or not isinstance(layer.get("source"), str) or not isinstance(layer.get("paths"), list):
                continue
            public = {"source": layer["source"], "paths": [v for v in layer["paths"] if isinstance(v, str)]}
            flags = layer.get("flags")
            if isinstance(flags, dict):
                public["flags"] = {k: v for k, v in flags.items() if k in public["paths"] and isinstance(v, bool)}
            item["layers"].append(public)
        result.append(item)
    return result


def coverage_gaps(overview):
    gaps = []
    for row in assessments(overview):
        if exact_render(row):
            continue
        chart = row.get("chart")
        name = chart.get("name") if isinstance(chart, dict) else chart
        if row.get("unscanned_images"):
            reason = "Discovered images lack SBOM evidence. Review the image handoff and rescan."
        elif row.get("status") == "assessment":
            reason = "Helm rendered with temporary values. Supply the intended assessment configuration and rescan."
        elif row.get("coverage") == "partial":
            reason = "Chart discovery was partial. Review the render diagnostics and static image candidates."
        else:
            reason = "Chart discovery was unsuccessful. Review the render diagnostics and supplied values."
        gaps.append(dict(type="Chart", item=name if isinstance(name, str) and name else "Helm chart",
                         reason=reason, source_file="—"))
    return gaps
