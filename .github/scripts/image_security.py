"""Evaluate both members of a CATS image index. Only the final verdict controls promotion."""
import argparse
from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re

ARCHES = ("amd64", "arm64")
LEVELS = ("UNKNOWN", "NEGLIGIBLE", "LOW", "MEDIUM", "HIGH", "CRITICAL")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def read(path):
    return json.loads(path.read_bytes())


def validate_index(path, digest):
    payload = path.read_bytes()
    if "sha256:" + hashlib.sha256(payload).hexdigest() != digest:
        raise ValueError("Mismatched image index digest")
    index = json.loads(payload)
    manifests = index["manifests"]
    by_arch = {m["platform"]["architecture"]: m["digest"] for m in manifests}
    if (len(manifests) != 2 or set(by_arch) != set(ARCHES)
            or any(m["platform"]["os"] != "linux" or not DIGEST.fullmatch(m["digest"]) for m in manifests)
            or len(set(by_arch.values())) != 2):
        raise ValueError("Expected one Linux image for each CATS architecture")
    return by_arch


def check_time(stamp, now, max_age=48):
    age = now - datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    if not -timedelta(minutes=10) <= age <= timedelta(hours=max_age):
        raise ValueError(f"Database outside freshness window: {stamp}")


def databases(root, now):
    trivy = read(root / "trivy-db.json")
    grype = read(root / "grype-status.json")
    kev = read(root / "kev.json")
    if trivy["Version"] != 2 or not grype["valid"] or grype.get("error"):
        raise ValueError("Missing or invalid scanner database")
    check_time(trivy["UpdatedAt"], now)
    check_time(grype["built"], now)
    known = {item["cveID"] for item in kev["vulnerabilities"]}
    if not known or len(known) != kev["count"] or not all(re.fullmatch(r"CVE-\d{4}-\d+", k) for k in known):
        raise ValueError("Invalid KEV catalog")
    check_time(kev["dateReleased"], now, max_age=30 * 24)
    return known, {"trivy": trivy["UpdatedAt"], "grype": grype["built"], "kev": kev["dateReleased"]}


def overrides(items, now):
    result = {}
    for item in items:
        key = tuple(item[field] for field in ("arch", "id", "package", "version"))
        if (key[0] not in ARCHES or key in result or
                any(not isinstance(x, str) or not x.strip() or "*" in x for x in key)
                or not all(item[field].strip() for field in ("owner", "ticket", "reason"))):
            raise ValueError("Exception requires an exact finding and documented approval")
        expiry = datetime.fromisoformat(item["expires"].replace("Z", "+00:00"))
        if not now < expiry <= now + timedelta(days=30):
            raise ValueError(f"Expired or overly long image exception: {key}")
        result[key] = item
    return result


def decision(severity, fixed, known):
    if known:
        return "KEV"
    if severity == "CRITICAL" or (severity == "HIGH" and fixed):
        return "block"
    return "warn" if severity == "HIGH" else "report"


def findings(arch, trivy, grype, known, exceptions):
    # Count a package version once across tools. Retain all paths and the strictest evidence.
    rows = {}

    def include(tool, advisory, package, version, severity, fixes, paths):
        if not all((advisory, version, package)) or severity.upper() not in LEVELS:
            raise ValueError("Unrecognized finding")
        # Trivy uses v1.x for Go's stdlib while Syft reports go1.x.
        if package == "stdlib" and re.fullmatch(r"v1\.\d+(?:\.\d+)?", version):
            version = "go" + version[1:]
        if any("site-packages/" in p or "dist-packages/" in p for p in paths):
            package = re.sub("[-_.]+", "-", package).lower()
        paths = ["/" + p.lstrip("/") if "/" in p and " " not in p else p for p in paths]
        key = (arch, advisory, package, version)
        row = rows.setdefault(key, dict(zip(("arch", "id", "package", "version"), key),
                                        severity="UNKNOWN", fixes=[], scanners=[], paths=[]))
        row["severity"] = max(row["severity"], severity.upper(), key=LEVELS.index)
        for field, values in (("fixes", fixes), ("scanners", [tool]), ("paths", paths)):
            row[field] = sorted(set(row[field]).union(v for v in values if v))

    for result in trivy["Results"]:
        for v in result.get("Vulnerabilities", []):
            include("trivy", v["VulnerabilityID"], v["PkgName"], v["InstalledVersion"],
                    v["Severity"], [v.get("FixedVersion")], [v.get("PkgPath") or result["Target"]])
    for match in grype["matches"]:
        v, pkg = match["vulnerability"], match["artifact"]
        aliases = {r["id"] for r in match.get("relatedVulnerabilities", []) if r["id"].startswith("CVE-")}
        ids = [v["id"]] if v["id"].startswith("CVE-") else sorted(aliases) or [v["id"]]
        for advisory in ids:
            include("grype", advisory, pkg["name"], pkg["version"], v["severity"],
                    v["fix"]["versions"] if v["fix"]["state"] == "fixed" else [],
                    [loc["path"] for loc in pkg["locations"]])
    for key, row in sorted(rows.items()):
        action = decision(row["severity"], bool(row["fixes"]), row["id"] in known)
        if action == "block" and key in exceptions:
            row["exception"] = exceptions[key]
            action = "excepted"
        row["action"] = action
        yield row


def scan(root, known, exceptions, grype_built):
    digest = (root / "digest").read_text().strip()
    members = validate_index(root / "index.json", digest)
    results = []
    for arch in ARCHES:
        tri, syft, gry, bom = (read(root / f"{arch}.{s}.json") for s in ("trivy", "syft", "grype", "cdx"))
        meta = tri["Metadata"]
        source = syft["source"]["metadata"]
        config = (root / f"{arch}.config").read_text().strip()
        manifest = (root / f"{arch}.manifest.json").read_bytes()
        if (not DIGEST.fullmatch(config) or source["imageID"] != config or meta["ImageID"] != config
                or "sha256:" + hashlib.sha256(manifest).hexdigest() != members[arch]
                or json.loads(manifest)["config"]["digest"] != config
                or gry["source"]["target"]["imageID"] != config
                or gry["descriptor"]["db"]["status"]["built"] != grype_built
                or meta["ImageConfig"]["architecture"] != arch or source["architecture"] != arch
                or not syft["artifacts"] or not bom["components"] or not isinstance(gry["matches"], list)
                or not any(r.get("Class") == "os-pkgs" and r.get("Packages") for r in tri["Results"])):
            raise ValueError(f"Incomplete or mismatched {arch} scan")
        results.extend(findings(arch, tri, gry, known, exceptions))
    return {"digest": digest, "platforms": members, "findings": results}


def summary(snapshot):
    rows = snapshot["findings"]
    return dict(packages=len(rows), cves=len({r["id"] for r in rows if r["id"].startswith("CVE-")}),
                fixable=sum(bool(r["fixes"]) for r in rows),
                severity=dict(Counter(r["severity"] for r in rows)),
                actions=dict(Counter(r["action"] for r in rows)))


def report(root, exceptions, now):
    known, dates = databases(root, now)
    current = scan(root / "after", known, overrides(exceptions, now), dates["grype"])
    blocked = [r for r in current["findings"] if r["action"] in ("KEV", "block")]
    data = {"generated": now.isoformat(), "sources": dates, "image": current, "summary": summary(current),
            "blocked": len(blocked), "exceptions": exceptions}
    lines = ["## CATS image security", "", f"Index `{current['digest']}`", "",
             f"**{'BLOCKED' if blocked else 'PASS'}** · {len(blocked)} blocking package findings", "",
             "Image | Unique CVEs | Critical | High | Medium | Low | Other | Fix available | No fix listed | KEV | Excepted",
             "---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:"]

    def describe(label, snapshot):
        for arch in ARCHES:
            stats = summary({"findings": [r for r in snapshot["findings"] if r["arch"] == arch]})
            levels = Counter(stats["severity"])
            actions = Counter(stats["actions"])
            lines.append(f"{label} {arch} | {stats['cves']} | {levels['CRITICAL']} | {levels['HIGH']} | "
                         f"{levels['MEDIUM']} | {levels['LOW']} | {levels['NEGLIGIBLE'] + levels['UNKNOWN']} | "
                         f"{stats['fixable']} | {stats['packages'] - stats['fixable']} | {actions['KEV']} | {actions['excepted']}")

    if (root / "before").is_dir():
        previous = scan(root / "before", known, {}, dates["grype"])
        describe("Previous", previous)
        data["previous"] = {"digest": previous["digest"], "summary": summary(previous)}
        old, new = [{row["id"] for row in group["findings"] if row["id"].startswith("CVE-")}
                    for group in (previous, current)]
        data.update(new=sorted(new - old), resolved=sorted(old - new))
    describe("Scanned", current)
    lines += ["", "Counts by severity are per architecture, advisory, package and installed version.",
              "The JSON report lists affected paths, available fixes and scanner evidence."]
    if "previous" in data:
        lines += ["", f"Compared with {data['previous']['digest']}, {len(data['resolved'])} CVEs resolved "
                  f"and {len(data['new'])} newly detected across both architectures."]
    lines += ["", f"Trivy DB {dates['trivy']} · Grype DB {dates['grype']} · KEV {dates['kev']}"]
    (root / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (root / "report.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return bool(blocked)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("reports", type=Path)
    parser.add_argument("--exceptions", type=Path, default=Path(".github/image-exceptions.json"))
    args = parser.parse_args()
    raise SystemExit(int(report(args.reports, read(args.exceptions), datetime.now(timezone.utc))))
