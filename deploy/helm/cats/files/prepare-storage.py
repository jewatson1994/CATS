"""Prepare a dedicated CATS filesystem before the portal accepts work."""
from pathlib import Path
import os
import shutil
import sys


root = Path("/storage")
for name in ("evidence", "oci_proxy_cache"):
    (root / name).mkdir(mode=0o750, exist_ok=True)

if sys.argv[1] == "full":
    for name in ("validator_data", "public_jobs", "patch_jobs", "export_jobs", "remediation_jobs"):
        (root / name).mkdir(mode=0o750, exist_ok=True)

    for name, mode in (("discovery_uploads", 0o2770), ("discovery_render_cache", 0o700)):
        directory = root / name
        directory.mkdir(exist_ok=True)
        os.chown(directory, 10003, 10003)
        directory.chmod(mode)

    # Kubernetes volumes start empty. Publish each baked-in dataset atomically
    # and preserve the security-data worker's refreshed generations on upgrade.
    for name, source in (("security_policy_data", "/app/policy"),
                         ("security_grype_db", "/opt/catscan/grype-db"),
                         ("security_trivy_db", "/opt/catscan/trivy-cache")):
        target = root / name
        if target.exists():
            continue
        staging = root / ("." + name + ".initializing")
        if staging.exists():
            shutil.rmtree(staging)
        shutil.copytree(source, staging, symlinks=True)
        staging.rename(target)
