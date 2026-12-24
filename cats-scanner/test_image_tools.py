"""Offline checks for the bundled CLI updater and all its Dockerfile mirrors."""
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import shutil
from unittest.mock import MagicMock
from urllib.request import HTTPRedirectHandler

import pytest


ROOT = Path(__file__).resolve().parents[1]
spec = spec_from_file_location("update_image_tools", ROOT / "scripts/update-image-tools.py")
pins = module_from_spec(spec)
spec.loader.exec_module(pins)


def release(version, **assets):
    return {"tag_name": f"v{version}", "prerelease": False, "draft": False,
            "assets": [{"name": name, "digest": "sha256:" + digest} for name, digest in assets.items()]}


def files(root, tool):
    return {path: (root / path).read_text(encoding="utf-8") for path in pins.locations(tool)}


def new_source(tool, version):
    _, module = pins.SOURCE_BUILDS[tool]
    return "\n".join(f"{module} v{version}{suffix} h1:{'A' * 43}=" for suffix in ("", "/go.mod"))


@pytest.mark.parametrize("tool", pins.TOOLS)
def test_checked_in_pins_are_consistent(tool):
    assert pins.read_pins(tool, files(ROOT, tool))["VERSION"]


@pytest.fixture
def checkout(tmp_path):
    for path in {path for tool in pins.TOOLS for path in pins.locations(tool)}:
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / path, tmp_path / path)
    return tmp_path


def test_refreshes_cosign_patches_and_both_architectures(checkout, monkeypatch):
    current = pins.read_pins("cosign", files(checkout, "cosign"))["VERSION"]
    major = int(current.split(".")[0])
    updated = f"{major}.100.0"
    latest = release(f"{major + 1}.0.0")
    stable = release(updated, **{"cosign-linux-amd64": "a" * 64, "cosign-linux-arm64": "b" * 64})
    releases = [latest, stable, release(f"{major}.99.9"), release(f"{major}.101.0-rc.1"),
                dict(release(f"{major}.101.0"), prerelease=True), dict(release(f"{major}.102.0"), draft=True)]

    def fetch(url):
        if url.startswith("https://sum.golang.org/"):
            return new_source("cosign", updated)
        return json.dumps(latest if url.endswith("/latest") else releases)

    monkeypatch.setattr(pins, "fetch", fetch)
    pins.update(checkout, ["cosign"])
    assert pins.read_pins("cosign", files(checkout, "cosign")) == {
        "VERSION": updated, "SHA256": "a" * 64, "SHA256_ARM64": "b" * 64,
    }


def test_refreshes_compose_build_defaults_and_validates_exact_filename(checkout, monkeypatch):
    new = "0.999.0"
    digest = "f" * 64
    filename = f"trivy_{new}_Linux-64bit.tar.gz"
    data = release(new, **{filename: digest, filename + ".sig": "a" * 64})
    monkeypatch.setattr(pins, "fetch", lambda url: new_source("trivy", new)
                        if url.startswith("https://sum.golang.org/") else json.dumps(data))
    pins.update(checkout, ["trivy"], allow_major=True)
    assert pins.read_pins("trivy", files(checkout, "trivy")) == {"VERSION": new, "SHA256": digest}


def test_rejects_republished_bytes_without_rewriting_checkout(checkout, monkeypatch):
    before = files(checkout, "grype")
    current = pins.read_pins("grype", before)["VERSION"]
    data = release(current, **{f"grype_{current}_linux_amd64.tar.gz": "0" * 64})
    monkeypatch.setattr(pins, "fetch", lambda url: json.dumps(data))
    with pytest.raises(ValueError, match="checksum changed"):
        pins.update(checkout, ["grype"])
    assert files(checkout, "grype") == before


def test_dockle_updates_go_source_pins_with_offline_binary(checkout, monkeypatch):
    version = "99.1.2"
    binary_digest = "a" * 64
    directory, module = pins.SOURCE_BUILDS["dockle"]
    records = [f"{module} v{version}{suffix} h1:{'A' * 43}=" for suffix in ("", "/go.mod")]
    sources = {
        "https://api.github.com/repos/goodwithtech/dockle/releases/latest": json.dumps(release(version)),
        f"https://github.com/goodwithtech/dockle/releases/download/v{version}/dockle_{version}_checksums.txt":
            f"{binary_digest}  dockle_{version}_Linux-64bit.tar.gz\n",
        f"https://sum.golang.org/lookup/{module}@v{version}": "\n".join(records),
    }
    monkeypatch.setattr(pins, "fetch", sources.__getitem__)
    pins.update(checkout, ["dockle"], allow_major=True)
    updated = files(checkout, "dockle")
    assert pins.read_pins("dockle", updated) == {"VERSION": version, "SHA256": binary_digest}
    assert all(line in updated[f"{directory}/go.sum"].splitlines() for line in records)


@pytest.mark.parametrize("tool", pins.SOURCE_BUILDS)
def test_rejects_changed_source_without_version_change(tool, monkeypatch):
    data = files(ROOT, tool)
    version = pins.read_pins(tool, data)["VERSION"]
    _, module = pins.SOURCE_BUILDS[tool]
    monkeypatch.setattr(pins, "fetch", lambda url: f"{module} v{version} h1:{'A' * 43}=")
    with pytest.raises(ValueError, match="source checksum changed"):
        pins.update_source(tool, data, version, version)


def test_later_failure_never_writes_earlier_updates(checkout, monkeypatch):
    before = files(checkout, "grype")
    results = iter([release("99.0.0", **{"grype_99.0.0_linux_amd64.tar.gz": "f" * 64}), release("99.0.0")])
    monkeypatch.setattr(pins, "fetch", lambda url: new_source("grype", "99.0.0")
                        if url.startswith("https://sum.golang.org/") else json.dumps(next(results)))
    with pytest.raises(ValueError):
        pins.update(checkout, ["grype", "compose"], allow_major=True)
    assert files(checkout, "grype") == before


def test_verify_checks_only_current_version_even_when_newer_exists(checkout, monkeypatch):
    before = files(checkout, "helm")
    current = pins.read_pins("helm", before)
    version = current["VERSION"]
    directory, module = pins.SOURCE_BUILDS["helm"]
    sources = {
        f"https://sum.golang.org/lookup/{module}@v{version}": before[f"{directory}/go.sum"],
        f"https://api.github.com/repos/helm/helm/releases/tags/v{version}": json.dumps(release(version)),
        f"https://get.helm.sh/helm-v{version}-linux-amd64.tar.gz.sha256sum":
            f"{current['SHA256']}  helm-v{version}-linux-amd64.tar.gz\n",
    }
    monkeypatch.setattr(pins, "fetch", sources.__getitem__)
    pins.update(checkout, ["helm"], check=True)
    assert files(checkout, "helm") == before


def test_kubectl_keeps_staging_modules_and_checksums_together(monkeypatch):
    data = files(ROOT, "kubectl")
    current = pins.read_pins("kubectl", data)["VERSION"]
    directory, _ = pins.SOURCE_BUILDS["kubectl"]

    def lookup(url):
        module, tag = url.split("/lookup/")[1].split("@")
        return "\n".join(f"{module} {tag}{suffix} h1:{'B' * 43}=" for suffix in ("", "/go.mod"))

    monkeypatch.setattr(pins, "fetch", lookup)
    pins.update_source("kubectl", data, current, "1.99.7")
    assert data[f"{directory}/go.mod"].count(" v0.99.7\n") == 9
    assert data[f"{directory}/go.sum"].count(" v0.99.7") == 18
    with pytest.raises(ValueError, match="must track kubectl"):
        pins.update_source("kubectl", data, current, "1.99.8")


def test_kubectl_stays_on_tested_minor_and_never_downgrades(monkeypatch):
    releases = [release("1.39.0"), release("1.38.2")]
    monkeypatch.setattr(pins, "fetch", lambda url: json.dumps(
        releases[0] if url.endswith("/latest") else release("1.38.4") if "/tags/" in url else releases))
    assert pins.get_release("kubectl", "1.38.1", False, False)["tag_name"] == "v1.38.2"
    assert pins.get_release("kubectl", "1.38.4", False, False)["tag_name"] == "v1.38.4"
    assert pins.get_release("kubectl", "1.38.1", False, True)["tag_name"] == "v1.39.0"


def test_rejects_stale_or_duplicate_pin():
    data = files(ROOT, "copa")
    data[pins.UNIFIED] = data[pins.UNIFIED].replace("ARG COPA_VERSION=", "ARG COPA_VERSION=9")
    with pytest.raises(ValueError, match="inconsistent"):
        pins.read_pins("copa", data)
    data[pins.UNIFIED] += "\nARG COPA_VERSION=0.0.1\n"
    with pytest.raises(ValueError, match="exactly one"):
        pins.read_pins("copa", data)


def test_token_only_sent_to_github_api_and_never_forwarded(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "example")
    response = MagicMock()
    response.__enter__.return_value.geturl.return_value = "https://example.org/ok"
    opener = MagicMock(return_value=response)
    monkeypatch.setattr(pins, "urlopen", opener)
    pins.fetch("https://api.github.com/repos/docker/compose/releases/latest")
    request = opener.call_args.args[0]
    assert request.get_header("Authorization") == "Bearer example"
    redirect = HTTPRedirectHandler().redirect_request(request, None, 302, "", {}, "https://example.org/ok")
    assert not redirect.has_header("Authorization")
    pins.fetch("https://get.helm.sh/helm.tar.gz.sha256sum")
    assert not opener.call_args.args[0].has_header("Authorization")
