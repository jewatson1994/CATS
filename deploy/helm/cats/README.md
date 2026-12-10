# Deploy CATS with Helm

Install this chart once per CATS instance. The default `full` mode runs the portal, OCI distribution endpoint, scan control, background workers and intelligence importer. A `replica` runs its own portal, OCI endpoint, operational database, polling worker and audit reporter. Use a separate namespace, Secret and storage for each instance. To collect inventory from a cluster and report to an existing portal, use the [runtime agent chart](../../../runtime-agent/README.md#kubernetes).

## Prepare the cluster

- Use Kubernetes 1.31 or newer with Linux amd64 nodes and Helm 3.17 or newer. The chart pulls `ghcr.io/jewatson1994/cats-tool` at the commit tag in `Chart.yaml`. To use a locally built or mirrored full image, set `image.reference` to its tag or digest. For private images, set `imagePullSecrets` to a list of Secret name objects. [Build the full image from source](../../../README.md#build-from-source)
- Provision a POSIX filesystem that supports ownership changes and concurrent writes across pods. Defaults are a 100 GiB ReadWriteMany claim for CATS, 20 GiB ReadWriteOnce for PostgreSQL and, in full mode, 64 GiB ReadWriteOnce for intelligence PostgreSQL. Select appropriate storage classes or supply a dedicated bound application claim with `persistence.existingClaim`. A single-node installation can use `persistence.accessModes: [ReadWriteOnce]` with all pods pinned to that node via `nodeSelector`.
- For full mode with action workers, prepare eligible nodes as described below. Use a CNI that enforces NetworkPolicy to restrict access to scan control and the optional patch broker. Reserve node disk space for the release image and temporary scans. The scan worker's scratch limit is 20 GiB.
- Size nodes for the worker limits or set explicit CPU and memory requests in `workerResources`. Kubernetes uses a container's limit as its request when that request is omitted. For example, the polling worker defaults to 1 CPU and 4 GiB.

### Full-mode worker nodes

On every eligible worker node, install the chart's OCI seccomp profile under the kubelet's seccomp directory. For the default kubelet root, run this from the repository root on the node, or include the same file in the node image.

```sh
sudo install -D -m 0644 deploy/helm/cats/files/discovery-seccomp-amd64.json \
  /var/lib/kubelet/seccomp/cats/discovery-seccomp.json
```

The kernel and runtime must support unprivileged user namespaces and Bubblewrap. Label each prepared node with `kubectl label node <node-name> cats-worker-isolation=ready` to match the node selector in the site values below. Each broker checks that the renderer works under its actual security context before taking work and during readiness checks. [Worker isolation and host requirements](../../worker-isolation.md)

On nodes using AppArmor, load the matching CATS profile and set `actionWorkers.appArmorProfile: cats-worker-actions`.

```sh
sudo install -m 0644 deploy/cats-worker-actions.apparmor /etc/apparmor.d/cats-worker-actions
sudo apparmor_parser --replace /etc/apparmor.d/cats-worker-actions
```

A replica needs no worker profiles. A full deployment with `actionWorkers.enabled: false` runs the portal and background services with discovery, scanning, remediation and patch processing unavailable. Docker-backed patching is opt-in. Set `actionWorkers.patchDockerSocket` to the host Docker socket path only on dedicated Docker nodes and constrain the action workers to those nodes. Access to this socket grants the patch broker control over that daemon. For private registry scans, `actionWorkers.registryAuthSecret` accepts a `kubernetes.io/dockerconfigjson` Secret in the release namespace.

## Create credentials

The chart references an existing Kubernetes Secret. For a new installation with bundled databases, the following example generates the required values. Run it in a POSIX shell, record your bootstrap password in your password manager, and protect the Fernet key alongside your database backups. For an external database use its existing password. Reuse the same Secret on upgrades.

```sh
kubectl create namespace cats
python3 - <<'PY'
from base64 import urlsafe_b64encode
from getpass import getpass
from json import dumps
from secrets import token_bytes, token_urlsafe
from subprocess import run

password = getpass("Choose a CATS bootstrap admin password: ")
if not password:
    raise SystemExit("A bootstrap password is required")
credentials = {
    "CATS_BOOTSTRAP_PASSWORD": password,
    "CATS_CONFIG_ENCRYPTION_KEY": urlsafe_b64encode(token_bytes(32)).decode("ascii"),
}
for key in ("PGPASSWORD", "INTELLIGENCE_DB_PASSWORD", "CATS_SCAN_WORKER_TOKEN", "CATS_PATCH_WORKER_TOKEN"):
    credentials[key] = token_urlsafe(48)
secret = {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "cats-credentials"},
          "type": "Opaque", "stringData": credentials}
run(["kubectl", "-n", "cats", "create", "-f", "-"], input=dumps(secret), text=True, check=True)
PY
```

A replica uses `PGPASSWORD`, `CATS_BOOTSTRAP_PASSWORD` and `CATS_CONFIG_ENCRYPTION_KEY`. The full deployment also uses `INTELLIGENCE_DB_PASSWORD`. Enabled scan and patch brokers use their respective tokens. A replica can read optional `CATS_AUDIT_HQ_URL`, `CATS_AUDIT_HQ_TOKEN` and `CATS_AUDIT_HQ_CA_B64` keys from the same Secret. Set `existingSecret` when using a different Secret name.

## Install and verify

Create a site values file. The following example enables HTTPS at an existing Ingress controller. Replace both hostnames, the TLS Secret, the ingress class and the trusted proxy addresses with your own. The TLS Secret must cover both names. Configure the proxy to overwrite client-supplied forwarded headers. Use only IPs or dedicated ranges belonging to that proxy so CATS can recognize HTTPS clients. Adjust controller-specific upload size and timeouts to accommodate your artifacts.

```yaml
ingress:
  enabled: true
  className: nginx
  portalHost: cats.example.org
  ociHost: registry.cats.example.org
  tlsSecret: cats-tls
  trustedProxyIPs: ["192.0.2.10"]
actionWorkers:
  nodeSelector:
    cats-worker-isolation: "ready"
  # On nodes running the named AppArmor policy, uncomment the next line.
  # appArmorProfile: cats-worker-actions
```

From the repository root, run the following against the intended Kubernetes context.

```sh
helm upgrade --install cats deploy/helm/cats -n cats -f site-values.yaml \
  --wait --timeout 30m
kubectl -n cats get pods,pvc
curl --fail https://cats.example.org/readyz
curl --fail https://registry.cats.example.org/healthz
```

In full mode, the portal can serve requests while the intelligence Job imports its first snapshot. Check the Job with `kubectl -n cats get jobs -l app.kubernetes.io/component=intelligence-importer` and confirm the installed package in the portal's Risk Intelligence view. The project measured a 43-minute first import and 24.3 GB of database tables and indexes, with additional disk needed for WAL and temporary files. To make Helm wait for the import, add `--wait-for-jobs` and allow time for the cold import on your hardware. [Measured import results](../../../docs/embedded-intelligence.md#measured-release-results)

To install the packaged chart, use the downloaded `cats-0.1.0.tgz` in place of `deploy/helm/cats`. The archive includes the node seccomp profile at `cats/files/discovery-seccomp-amd64.json`.

Sign in to the portal as `admin` (or `bootstrapUsername`) and change the bootstrap password. The default Services are ClusterIP. For a local readiness check with ingress disabled, run `kubectl -n cats port-forward svc/cats-portal 8000:8000` and open `http://127.0.0.1:8000/readyz`. Keep `secureCookies: true` for HTTPS. If you supply your own external proxy, set `ingress.portalHost`, `ingress.trustedProxyIPs` and `ociHostname` to match it.

For a replica, create its credentials in its own namespace, set its own hostnames and storage values, and install with `--set mode=replica`. Configure its upstream and signing trust in CATS after installation. [Replica synchronization runbook](../../../docs/oci-replica-deployment-runbook.md)

## Storage and upgrades

To use managed PostgreSQL, provision the operational database and a separate intelligence database for full mode. For each external database, set `enabled: false`, `host`, `port`, `name` and `username` under `database` or `intelligenceDatabase`, and set the corresponding password in the release Secret. The database users need to create and migrate their respective tables. Database credentials travel separately from the connection URL.

Keep the release name, namespace, claim and Secret stable. The portal prepares the filesystem on first start and preserves refreshed scanner data on subsequent starts. A Helm upgrade reruns the intelligence import in full mode. Run the same install command with the desired image and values. The chart-created application PVC and StatefulSet data claims survive a normal Helm uninstall. To adopt an existing application claim, set `persistence.existingClaim`. Back up and restore the databases, application filesystem and encryption key together.

The chart writes pod logs to the cluster logging system. Configure backups through your storage or database service. The Docker-host provisioner and isolated validator appliance have their own deployment procedures. [Deployment templates](../../../templates/README.md) · [Validator appliance](../../../docs/validator-appliance.md)

All chart settings and defaults are in [values.yaml](values.yaml).
