#!/usr/bin/env python3
"""Refresh bundled CLI pins from upstream, or verify the checked-in versions with --check."""

import argparse
import json
import os
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parents[1]
SCANNER = "cats-scanner/Dockerfile"
UNIFIED = "cats-image/Dockerfile.all-in-one"
PORTAL = "portal/Dockerfile"
REPLICA = "portal/Dockerfile.replica"
COMPOSE = "cats-scanner/compose.yaml"
SOURCE_BUILDS = {
    "syft": ("cats-scanner/security-tools/syft", "github.com/anchore/syft"),
    "grype": ("cats-scanner/security-tools/grype", "github.com/anchore/grype"),
    "trivy": ("cats-scanner/security-tools/trivy", "github.com/aquasecurity/trivy"),
    "helm": ("cats-scanner/clients/helm", "helm.sh/helm/v4"),
    "kubectl": ("cats-scanner/clients/kubectl", "k8s.io/kubernetes"),
    "compose": ("cats-scanner/clients/compose", "github.com/docker/compose/v5"),
    "dockle": ("cats-scanner/dockle", "github.com/goodwithtech/dockle"),
    "kind": ("cats-scanner/utilities", "sigs.k8s.io/kind"),
    "cosign": ("cats-image/cosign", "github.com/sigstore/cosign/v2"),
}
TOOLS = {
    "syft": ("anchore/syft", "syft_{v}_linux_amd64.tar.gz"),
    "grype": ("anchore/grype", "grype_{v}_linux_amd64.tar.gz"),
    "trivy": ("aquasecurity/trivy", "trivy_{v}_Linux-64bit.tar.gz"),
    "dockle": ("goodwithtech/dockle", "dockle_{v}_Linux-64bit.tar.gz"),
    "helm": ("helm/helm", "helm-v{v}-linux-amd64.tar.gz"),
    "kind": ("kubernetes-sigs/kind", "kind-linux-amd64"),
    "kubectl": ("kubernetes/kubernetes", "kubectl"),
    "copa": ("project-copacetic/copacetic", "copa_{v}_linux_amd64.tar.gz"),
    "compose": ("docker/compose", "docker-compose-linux-x86_64"),
    "cosign": ("sigstore/cosign", "cosign-linux-{arch}"),
}
VERSION = r"[0-9]+\.[0-9]+\.[0-9]+"
SHA256 = r"[a-f0-9]{64}"


def fetch(url):
    request = Request(url, headers={"User-Agent": "cats-cli-pin-updater"})
    token = os.environ.get("GITHUB_TOKEN")
    if token and urlsplit(url).netloc == "api.github.com":
        request.add_unredirected_header("Authorization", f"Bearer {token}")
    with urlopen(request, timeout=45) as response:
        if urlsplit(response.geturl()).scheme != "https":
            raise ValueError(f"Rejected non-HTTPS redirect from {url}")
        return response.read().decode("utf-8")


def stable_version(release):
    tag = release["tag_name"]
    if not release["draft"] and not release["prerelease"] and re.fullmatch("v" + VERSION, tag):
        return tag[1:]
    return None


def version_key(version):
    return tuple(map(int, version.split(".")))


def get_release(tool, current, check, allow_major):
    repo, _ = TOOLS[tool]
    base = f"https://api.github.com/repos/{repo}/releases"
    if not check:
        # Keep kubectl within the tested minor until the bundled kind node moves.
        prefix = 0 if allow_major else (2 if tool == "kubectl" else 1)
        key = version_key(current)
        latest = json.loads(fetch(f"{base}/latest"))
        candidate = stable_version(latest)
        if not candidate:
            raise ValueError(f"{tool}: invalid latest release")
        if version_key(candidate)[:prefix] == key[:prefix]:
            if version_key(candidate) >= key:
                return latest
        else:
            # A maintained older major (e.g. Cosign 2) may still get security fixes.
            releases = json.loads(fetch(f"{base}?per_page=30"))
            candidates = {version_key(v): release for release in releases
                          if (v := stable_version(release)) and version_key(v)[:prefix] == key[:prefix]}
            if candidates and max(candidates) >= key:
                return candidates[max(candidates)]
    tagged = json.loads(fetch(f"{base}/tags/v{current}"))
    if stable_version(tagged) != current:
        raise ValueError(f"{tool}: expected stable tag v{current}")
    return tagged


def checksum(tool, release, arch):
    repo, pattern = TOOLS[tool]
    version = stable_version(release)
    asset = pattern.format(v=version, arch=arch)
    if tool == "kubectl":
        digest = fetch(f"https://dl.k8s.io/v{version}/bin/linux/amd64/kubectl.sha256").strip()
    elif tool in {"helm", "dockle"}:
        # Helm distributes outside GitHub. Older Dockle assets have no API digest.
        url = (f"https://get.helm.sh/{asset}.sha256sum" if tool == "helm" else
               f"https://github.com/{repo}/releases/download/v{version}/dockle_{version}_checksums.txt")
        digest, = re.findall(rf"^({SHA256})[ \t]+\*?{re.escape(asset)}\r?$", fetch(url), re.M)
    else:
        item, = [item for item in release["assets"] if item["name"] == asset]
        digest = item.get("digest") or ""
        if not digest.startswith("sha256:"):
            raise ValueError(f"Missing upstream SHA-256 for {asset}")
        digest = digest.removeprefix("sha256:")
    if not re.fullmatch(SHA256, digest):
        raise ValueError(f"Invalid upstream SHA-256 for {asset}")
    return digest


def locations(tool):
    """Each value is written once per file, including architecture-specific mirrors."""
    if tool == "cosign":
        result = {UNIFIED: ("VERSION", "SHA256"), PORTAL: ("VERSION", "SHA256"),
                  REPLICA: ("VERSION", "SHA256_AMD64", "SHA256_ARM64")}
    else:
        result = {SCANNER: ("VERSION", "SHA256")}
    if tool in {"trivy", "dockle", "helm"}:
        result[COMPOSE] = ("VERSION", "SHA256")
    if tool in SOURCE_BUILDS:
        directory, _ = SOURCE_BUILDS[tool]
        result[f"{directory}/go.mod"] = ("VERSION",)
        result[f"{directory}/go.sum"] = ()
    if tool in {"helm", "kubectl", "compose", "copa"}:
        result[UNIFIED] = ("VERSION", "SHA256") if tool == "copa" else ("VERSION",)
    return result


def fields(tool, files):
    for path, suffixes in locations(tool).items():
        for suffix in suffixes:
            name = f"{tool.upper()}_{suffix}"
            pattern = (rf"^ +{name}: \$\{{{name}:-([^}}]+)\}}$" if path == COMPOSE
                       else rf"^ARG {name}=(.+)$")
            if path.endswith("/go.mod"):
                _, module = SOURCE_BUILDS[tool]
                pattern = rf"^[ \t]*(?:require )?{re.escape(module)} v({VERSION})(?:[ \t]+//.*)?$"
            matches = list(re.finditer(pattern, files[path], re.M))
            if len(matches) != 1:
                raise ValueError(f"{path}: expected exactly one pin for {name}")
            yield path, suffix.removesuffix("_AMD64"), matches[0]


def read_pins(tool, files):
    pins = {}
    for path, key, match in fields(tool, files):
        value = match[1]
        if not re.fullmatch(VERSION if key == "VERSION" else SHA256, value):
            raise ValueError(f"{path}: invalid {tool} {key}")
        if pins.setdefault(key, value) != value:
            raise ValueError(f"{path}: inconsistent {tool} {key}")
    return pins


def update_source(tool, files, current, version):
    """Pin the module and its manifest together using the public Go checksum database."""
    directory, primary = SOURCE_BUILDS[tool]
    path = f"{directory}/go.sum"

    def record(module, text, tag, suffix):
        prefix = f"{module} v{tag}{suffix} h1:"
        matches = re.findall(rf"^{re.escape(prefix)}[A-Za-z0-9+/]{{43}}=$", text, re.M)
        if len(matches) != 1:
            raise ValueError(f"Expected exactly one source checksum for {module} v{tag}{suffix}")
        return matches[0]

    modules = [(primary, current, version)]
    if tool == "kubectl":
        # Kubernetes publishes its staging modules at v0.<minor>.<patch>.
        manifest = f"{directory}/go.mod"
        prior = "0." + current.split(".", 1)[1]
        target = "0." + version.split(".", 1)[1]
        for name in ("api", "apimachinery", "cli-runtime", "client-go", "component-base",
                     "component-helpers", "kubectl", "metrics", "streaming"):
            module = f"k8s.io/{name}"
            pattern = rf"^([ \t]*{re.escape(module)} )v{re.escape(prior)}$"
            files[manifest], count = re.subn(pattern, rf"\g<1>v{target}", files[manifest], flags=re.M)
            if count != 1:
                raise ValueError(f"{module} must track kubectl at v{prior}")
            modules.append((module, prior, target))
    for module, prior, target in modules:
        upstream = fetch(f"https://sum.golang.org/lookup/{module}@v{target}")
        for suffix in ("", "/go.mod"):
            old = record(module, files[path], prior, suffix)
            new = record(module, upstream, target, suffix)
            if prior == target and old != new:
                raise ValueError(f"{tool} {version}: source checksum changed without a version change")
            files[path] = files[path].replace(old, new)


def update(root, tools, check=False, allow_major=False):
    files = {path: (root / path).read_text(encoding="utf-8") for tool in tools for path in locations(tool)}
    original = files.copy()
    for tool in tools:
        pins = read_pins(tool, files)
        current = pins["VERSION"]
        release = get_release(tool, current, check, allow_major)
        version = stable_version(release)
        new = {"VERSION": version, "SHA256": checksum(tool, release, "amd64")}
        if tool == "cosign":
            new["SHA256_ARM64"] = checksum(tool, release, "arm64")
        if version == current and pins != new:
            raise ValueError(f"{tool} {current}: checksum changed without a version change")
        if tool in SOURCE_BUILDS:
            update_source(tool, files, current, version)
        if version == current:
            print(f"{tool} {current} verified")
            continue
        print(f"{tool} {current} -> {version}")
        for path, key, match in fields(tool, files):
            text = files[path]
            files[path] = text[:match.start(1)] + new[key] + text[match.end(1):]
    # A failed fetch or invalid pin must never leave a partially refreshed toolchain.
    if not check:
        for path, content in files.items():
            if content != original[path]:
                (root / path).write_text(content, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tool", action="append", choices=TOOLS, help="Limit to one tool (repeatable)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Verify existing pins without changing files")
    mode.add_argument("--allow-major", action="store_true", help="Allow major or kubectl minor changes for --tool")
    args = parser.parse_args()
    if args.allow_major and not args.tool:
        parser.error("--allow-major requires an explicit --tool")
    try:
        update(ROOT, args.tool or TOOLS, args.check, args.allow_major)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        sys.exit(f"Image tool pin check failed: {exc}")
