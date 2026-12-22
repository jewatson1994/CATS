# Cyber approvals and approved releases

Cyber approval records a decision on a retained service snapshot. Registry publication is a separate operation. A release can be approved while publication is pending, publishing, or failed; consumers should retrieve artifacts only from a successfully published release.

After you approve a snapshot, the review and **Approved Releases** pages update automatically. **Published** means the Cyber registry has received the release. **Done** means all requested destinations have received it. If publication fails, review the failed step and correct the cause. Authorized reviewers can choose **Retry publication** from either page. If only the additional delivery fails, open the approved release to retry that copy.

For an automatically prepared Kubernetes candidate, open the application under Services and follow the [runtime release workflow](runtime-release-workflow.md).

## Request a review

Open a service and choose **Request Cyber Approval**, or use its **Approvals** tab. Select **Current Service** or a specific **CATS Remediated** candidate in the release variant selector, then submit. Candidates are associated with the current service scan and version.

Submission is gated on retained evidence completeness, not a clean vulnerability result. Missing scanner/SBOM evidence, skipped artifacts recorded as missing evidence, lost declared chart sources or dependencies, and corrupt retained files must be corrected. Remaining vulnerabilities, failed or skipped deployment verification, and absent configuration scans or Helm charts are presented for Cyber review. **CATS Remediated** identifies remediation provenance; it does not assert that every check passed or that deployment was verified.

Under **Release destinations**, review the registry and namespace shown for the **Cyber destination**. If the service has no eligible destination, you can still submit the evidence. Cyber must select a configured destination and have signing available before approving.

To send an additional copy, select **Additional service destination (optional)** when requesting approval. Leave **Cyber destination only** selected to send one copy. The selector lists registries saved for this service. To add one, follow **Manage OCI destinations in Service remediation**, open **OCI destinations**, save the registry, then return to the request. Choose a different registry or namespace from the Cyber destination. For a destination with a blank namespace, approved releases use `cyber-approved`.

| Destination | Who configures it | What the choice applies to |
| --- | --- | --- |
| Cyber destination | An administrator under **Settings → OCI Registry → Release destination** | The portal uses the designated default when it is enabled and the service meets its group restrictions. Otherwise it selects the eligible destination with the lowest ID. |
| Additional service destination | A service manager under **Service remediation → OCI destinations** | One optional recipient for this approval request. Selecting it sends the approved artifacts and their signed body of evidence. Each new request starts with **Cyber destination only**. |

Open **Requested release destinations** on the review page to confirm the recorded registry and namespace before deciding. The approval retains the artifact and evidence snapshot, variant, version, and scan date. Later service edits and scheduled scans preserve this record.

Container tags are accepted without requiring a manually supplied digest. When the scan did not retain an image digest, Cyber sees that the tag will be resolved at publication and could identify different content from the scanned image. Publication records the resolved digest before copying, reuses it on retries, and signs the exact published content. Retained remediation image archives are copied from their checked snapshot bytes. Approved Releases and offline bundles record the final immutable references and signatures.

## Review and decide

Select a severity bar to see the top five container images ranked by finding observations for that severity and filter the findings table. Select a container in that ranking to filter the table to its exact image reference, together with the other active filters. Select it again or use **Clear container filter** to remove that filter. Repeated package or scanner observations count separately; this is not a count of unique CVEs or running containers. The ranking uses the complete retained snapshot, independent of the table's search and risk filters. Observations without an image are reported separately.

New requests freeze KEV/EPSS lookups from the portal's installed intelligence catalogs together with the KEV catalog version/release date and EPSS model version/score date. The review shows when this intelligence was captured at request submission; these are review-time datasets, not a claim about the original scanner's feed versions. Later feed refreshes do not change a submitted review. Original scan results remain intact, and `frozen-snapshot.json` in the evidence ZIP includes the review intelligence. Missing or invalid catalogs produce unknown intelligence, not a negative result. Older requests retain their original values and show dataset provenance as not recorded; CATS does not backfill them from today's feeds. No new environment settings are required.

The top-level **Approvals** queue lists pending, approved, and denied requests. Open a request to inspect its artifacts, findings, mitigations, exceptions, remediation provenance, coverage and verification notes, destination, and complete snapshot. Cyber can approve images with remaining vulnerabilities. Authorized reviewers must enter a rationale when approving or denying. Destination and signing identity are bound before approval; these publication settings must be available to approve. Denial does not require publication setup. Approval does not mean that registry publication has succeeded.

For OCI pulls, each owning group chooses approved releases, compliance rules, or both. In either mode that requires approval, CATS checks signed validity, revocation, active-release state and any continuous conditions on that approval. Compliance rules can independently deny a pull when the group requires them. Exact artifact identity, retained evidence integrity, service lifecycle and public/private consumer access apply in all modes. To stop distribution in every mode, suspend the repository mapping. See [Group pull policy](oci-proxy.md#group-pull-policy).

## Configure Cyber-approved POA&Ms

Open **General Policy → Cyber-approved POA&Ms**. The global default is **Apply normal compliance rules**. Select **Count covered findings as compliant** to enable relief. Each group can inherit the global selection or set its own value. Save the relevant policy. Existing release decisions and the findings themselves stay on record.

For a finding to qualify, an independent reviewer must have approved its active plan through the CATS POA&M workflow. The service, vulnerability or configuration finding, current occurrence and any version restriction must match. The approved due date must still be in the future. A pending extension cannot extend that deadline. Unapproved, expired, closed, revoked and undated plans give no relief.

This setting affects local compliance results, including dashboards, service details, finding classification, reports, exports and OCI compliance checks. The finding remains open and visible. Imported assessments keep their publisher's decision. A continuous rule that counts critical findings can separately accept approved POA&Ms even if the group does not. The **compliance** condition requires both the rule and the effective general policy to accept them. In a group requiring both approval and compliance, both checks must pass.

## Set up continuous approval

Deploy the matching portal, OCI proxy and remediation worker together. Start the portal to initialize the control, evaluation history and template tables. Keep the worker running with access to the original signing key, release storage and current scan evidence. Use synchronized clocks. Existing approvals keep their original terms. To switch a time-based release, submit a new request.

1. In **Approvals**, open a pending request and choose **Continuous**. The default for new requests remains time-based.
2. Start with **Standard**, **Strict**, **Monitor** or a saved service template. Leave **This release only** selected to cover the reviewed inventory. Choose **Service and future candidates** for automatic consideration of later versions.
3. Set each condition's threshold and action. For a denial, choose grace hours and automatic or manual recovery. Select which applicable rules may accept approved POA&Ms, exceptions or trusted VEX. Evidence integrity always blocks immediately.
4. Use **Test policy** to see the effect on the snapshot. Resolve blocking conditions, enter a rationale and approve. Saving a template makes a copy for later use. Editing a template does not change approved releases.
5. In **Approved Releases**, open the release to see results, deadlines, the next scan, signed validity and history. Cyber can re-evaluate, change the policy, request an eligible rescan, suspend, reinstate or revoke. Warnings, holds and worker errors also appear in portal notifications.

For example, Cyber could set the following conditions on a release.

| Condition | Action | Grace | Recovery |
| --- | --- | --- | --- |
| More than zero critical findings | Deny, accept approved POA&Ms | None | Automatic |
| More than zero high findings | Warn | None | Warning clears when resolved |
| Scan age reaches seven days | Deny | 24 hours | Manual |

With these settings, a covered critical finding stops blocking the next eligible pull as soon as Cyber approves the matching POA&M. When the plan expires, the finding counts again. If the scan has also been stale for 24 hours, a fresh qualifying assessment and Cyber reinstatement are both required. Every blocking condition must clear. Warnings allow pulls. Repeated checks do not restart grace. Age-based grace starts when the evidence crosses its limit. Other grace periods start at the first observed violation. Explicit suspension requires Cyber action and revocation is final.

### Future versions and rescans

Each service can have one standing policy based on a complete current-service scan. A later eligible service version must have a new complete assessment after the decision, the same owning group, destination and signing identity, and authorized accounts. CATS considers an eligible pending request or creates one using the original requester's permissions. It does not override an earlier decision. Image-only, distribution, remediation, runtime, amendment, revision and additional-destination requests cannot act as standing baselines.

New repositories, images, containers, registries, dependencies and privileges are compared with the original baseline once per candidate. A warning is recorded. A failed deny or Cyber review condition leaves the candidate pending for a human decision. A successful candidate gets its own signed approval with a copy of the ongoing conditions, including their grace and recovery settings. Later edits or revocation of the standing policy affect future admissions. Manage already issued releases individually.

Continuous checks require intact retained evidence and an exact inventory of pinned images. Counts reflect the scan's coverage and filters. A newer complete service assessment can update vulnerability evidence only when its image inventory matches. Original deployment and chart evidence remain bound to the reviewed snapshot. The signature condition requires a verified CATS publication receipt under the same signing key for each image. Use **Test policy** before requiring this proof for a first publication.

For eligible current service releases, **Schedule rescans** accepts an interval of 1–365 days. The scheduler needs registry images pinned by digest and permission to edit and export the service, ingest scans and request approval. Keep the interval shorter than the maximum scan age. Charts, archives, distributions and historical versions require separate assessment. A failed rescan never refreshes the scan date.

### Signed validity and disconnection

The worker normally checks due releases every minute. The CATS proxy also evaluates the applicable policy at pull time, including cached content. The policy can continue indefinitely. The original signed window lasts one day and subsequent signed authorizations last at most 24 hours, capped at any earlier known grace deadline. Renewal normally starts with 12 hours remaining. A worker or signing failure can therefore stop access when signed authority expires. Check the release history and signing identity before retrying.

Download a fresh offline ZIP from **Approved Releases**. The included verifier checks a detached authorization tied to that release and snapshot in addition to the original signatures. A disconnected machine cannot receive a later suspension, revocation or new evidence until it reconnects or the authorization expires. Import does not stop running workloads. External admission tools reading only the original annotations and replicas do not receive these renewals. Use the CATS proxy where live enforcement is required.

## Retrieve a release

The **Approved Releases** catalog separates the Cyber decision from publication status. Open a release to inspect the decision record, destination, immutable artifact references, signature evidence, and available evidence or offline downloads. Pull and deployment instructions are shown with the release. Deploy the immutable references recorded there instead of a mutable tag.

### Pull the approved containers through CATS

1. Open the release and find **Pull release images from CATS**. The list comes from the approved snapshot, so a scheduled scan can replace a container in the current service inventory without changing this list.
2. Choose **Pull from CATS** beside the image. For a private route, run the displayed login command using a CATS machine account with access to the repository. Public routes allow anonymous pulls.
3. Copy and run the displayed digest-pinned pull command. Use its image reference in your deployment configuration. Repeat for each container the deployment uses.

CATS evaluates the service ID, repository mapping, artifact digest, and owning group's current pull policy when it generates a command and again at pull time. A missing scan-time image digest or mapping, inactive governed revision, or policy denial can make an image unavailable. The dialog reports the reason. Gateway mappings are configured separately from additional delivery destinations. On a replica, open **Imported approved releases**, find the active release, and expand **Approved artifact inventory** for pull commands through that installation's gateway.

**Supporting evidence → Artifacts** shows the original sources reviewed by Cyber. For a service with ID `demo` and destination namespace `cyber-approved`, publishing `docker.io/library/node` writes `cyber-approved/demo/node` in the destination registry. Each image and chart receives an `approval-<approval-id>-<artifact-number>` tag. The signed receipt maps each source to its exact destination digest, including when two sources share the same image name. Charts live under `demo/charts/<chart-name>` within the project, and release documents under `demo/releases` with immutable sequence discovery tags. Service IDs and chart names that cannot be used literally in a repository get a deterministic encoded name. [Portable approved releases](portable-approved-releases.md) describes replication and disconnected verification.

For Docker Hub sources the worker contacts Docker's registry and token service, and follows Docker's content-delivery redirect for image layers. A Harbor destination that serves its own layers needs no blob redirect setting for this workflow. A disconnected worker needs an accessible source or mirror containing the approved image. [Docker network endpoints](https://docs.docker.com/desktop/enterprise/allow-list/)

### Check publication and additional delivery

**Publication** shows the Cyber destination's receipt. After Cyber publication succeeds, CATS queues the optional copy on the remediation worker. **Additional service delivery** shows the selected service registry, its delivery status, and the immutable release reference after verification. The worker verifies the copied artifacts, signatures, and evidence against the signed manifest. A failed second copy leaves the primary Cyber publication available.

Use **Refresh publication** to see the latest status and error. Choose the retry action for the affected destination.

- **Retry publication** retries the approved snapshot at the Cyber destination.
- **Retry additional release delivery** retries the service copy after the Cyber release has published. The approval must still be valid.
- On revocation, CATS also queues a copy of the signed revocation event for the selected service destination once the primary revocation publishes. **Retry additional revocation delivery** retries that event.

Cyber reviewers or authorized service managers can retry the additional delivery. If an endpoint, namespace, or destination CA changed, restore the settings recorded for review before retrying. A different recipient requires a new approval request. The original approval and expiry apply to both copies.

Revoked releases and their retained artifacts remain available for audit history only and are no longer authorized for deployment. Revocation does not remove already imported artifacts or automatically enforce a policy in running clusters. Registry access controls and deployment admission policies must enforce who can retrieve or deploy those artifacts.

## Verify and import offline

Obtain the trusted signing key fingerprint independently from your Cyber approver. A public key packaged with a download cannot establish trust by itself. Download the published offline bundle and extract it into an empty directory. The included `README.txt` documents the exact commands for that bundle.

Verification requires **Python 3** and **Cosign 2.x**. Import additionally requires **ORAS 1.2 or later**, access to the target OCI registry, prior ORAS/Cosign login, and configured registry CA trust. Verify all retained evidence, OCI layers, and artifact signatures before import:

```sh
python verify-import.py --fingerprint sha256:<trusted-key-fingerprint>
python verify-import.py --fingerprint sha256:<trusted-key-fingerprint> --destination registry.example/team/release
```

The signed `release-manifest.json` maps source images and charts to their approved digest references. The import command prints each source, published reference, and new target reference. Use that source-to-target mapping to supply environment-specific Helm values and image overrides pointing to the imported immutable digests. Retained charts are not rewritten after approval. Configure registry immutability and retention, and deployment signature/admission policies separately; publication alone does not enforce approved-only deployment.

## Configure destinations

Administrators with `release.destination.manage` can open **Settings → OCI Registry → Release destination**. The same page is available under **Administration → OCI Registry**.

1. Enter the registry name, HTTPS host and target namespace. Add publishing credentials if required. Choose any group restrictions, custom CA and deployment instructions. Leave the group list empty to allow all groups.
2. To serve pulls through CATS, leave **Set up the upstream and project mapping in this save** checked. Select an existing enabled connection to that host or configure a new one. Use a separate read-only account for a private project. Anonymous reads require an upstream that accepts them. Explicitly reusing the publishing credentials stores a separate copy, so rotate both copies later.
3. Review the mapping and choose **Save destination and pull route**. By default, the pull project matches the destination namespace. For example, mapping `approved/*` to `production/*` lets service 42 request `approved/42/team/api` for the upstream image `production/team/api`. A conflict or failed validation leaves the destination, upstream and mapping unchanged.
4. For private service pulls, configure [machine account grants](oci-proxy.md#map-a-harbor-project) under **Advanced distribution**. Saving a pull route does not grant consumer access or deploy the gateway.

For publication alone, uncheck pull setup. Use this option with nested namespaces and configure exact service mappings separately. Existing destinations open in publication-only mode to protect existing pull connections and grants. Leave saved publishing credentials and custom CA blank to keep them. Changing the registry host requires a replacement token if one was saved. A matching enabled upstream and active mapping can be reused without changing their credentials, policy or grants.

Configure a reachable OCI registry and credentials permitted to publish into the selected namespace. Keep source-registry credentials and CA trust configured so the worker can retrieve all approved artifacts. Configure the global Cosign signing key before Cyber approves publication, and distribute its trusted public-key fingerprint independently to consumers. Restrict destination groups to the intended services and assign `approval.request`, `approval.decide`, and `release.destination.manage` separately; requesting a snapshot also requires service export access. Catalog reading uses service viewing access, while retained downloads require service export access.

Publication runs as a durable job on the existing **remediation-worker**. Rebuild and upgrade the portal and workers together so they use the same application version; this feature needs no additional Compose services. Keep the existing durable database and artifact storage volumes. Inspect the release publication error and retry the same snapshot after correcting registry, signing, or worker availability issues.

Approval history preserves service and account provenance. Services and accounts referenced by approval records cannot be deleted; archive a service or disable an account instead.

Request and decision permissions are separate. The server checks service/group access, evidence readiness, immutable snapshot identity, and publication authorization; disabled buttons are only a convenience and do not replace server enforcement.

## Frontend integration

Page envelopes use `cyber_approvals`, `approved_releases`, and `approved_release_destinations`. Their routes are `/cyber-approvals`, `/approved-releases`, and `/admin/approved-release-destinations`. Detail pages use `?id=`, and service links use `?service=`. JSON mutations use the existing same-origin request helper and `X-CSRF-Token` header. Service readiness and request creation are refreshed from the server before review.

## Approval expiry

The following fixed lifetime applies to **time-based** approvals. Continuous approvals use the [short signed windows described above](#signed-validity-and-disconnection).

New time-based Cyber approvals expire **90 days after the approval decision** by default. Administrators can change **Settings → Image signing (Cosign) → Cyber approval lifetime (days)** to any whole number from 1 to 3650 and save the signing configuration. This setting can be saved before keys are uploaded, survives key rotation/removal, and takes effect without restarting services. Existing signing keys are preserved when only the lifetime changes.

The saved setting takes precedence over `CATS_CYBER_APPROVAL_VALIDITY_DAYS`, which remains an optional deployment default until a lifetime is saved in Settings. If neither is configured, CATS uses 90 days. No Compose or `.env` edit, database migration, or additional service is required for the Settings control; deploy the updated portal image to expose it.

Changes affect **future approvals only**. The duration is frozen when Cyber approves; retrying publication, re-signing during a retry, downloading, or copying to another OCI never renews it. Request and approve a new snapshot to renew authorization.

Approved Releases displays the expiry and distinguishes valid, expiring soon (within seven days), expired, revoked, and reapproval-required releases. Expired releases cannot be published or retried. Their historical evidence and downloads remain available for audit. Previously signed releases without a signed expiry require new Cyber approval; CATS does not invent an expiry for an old signature. Previously downloaded verification scripts are not updated retroactively.

The signed release manifest contains `approval.approved_at`, `approval.expires_at`, and `approval.validity_days`. Each published image, Helm chart, and release artifact also carries these signed Cosign annotations:

- `io.cats.approval.type`: `cyber-approved-v1`
- `io.cats.approval.release`: the release key
- `io.cats.approval.approved-at`: the UTC approval timestamp
- `io.cats.approval.expires-at`: the UTC expiry timestamp

The offline verifier/importer validates the manifest signatures, requires matching signed dates on every artifact, and rejects a missing, malformed, future, or expired window using the importing system's UTC clock. It rechecks during import; if expiry occurs mid-import, already copied artifacts can remain but authorization is not extended. Exact-byte OCI transfers preserve the signatures and dates. The evidence ZIP's detached signature remains useful for historical integrity; deployment authorization comes from the signed release manifest and artifact annotations.

### Enforce expiry in a consuming cluster

Cryptographic signatures remain verifiable after authorization expires. A generic `cosign verify` or a cluster rule that only requires a trusted signature does **not** reject an expired approval. Consumers must enforce the signed window against a trustworthy local clock. Expiry does not delete registry content, evict running Pods, or propagate later revocations into disconnected systems.

An optional [Kyverno policy example](../templates/kyverno-cyber-approval-expiry.yaml) verifies the signed annotations and checks the date at admission. It is not installed by CATS. Replace its public-key placeholder with your independently trusted CATS public key, configure registry authentication and CA trust, disable the Kyverno admission controller image-verification cache (`--imageVerifyCacheEnabled=false`), and test against your installed Kyverno version before rollout. Namespace labels selecting enforcement must be controlled by cluster administrators. Put the release key and exact signed timestamps on Pod metadata (for Deployments, `spec.template.metadata.annotations`). The example requires every image in a Pod, including sidecars, to have approval for the same release/window. It checks Pod creation and updates; already running workloads are not automatically stopped.

The example follows Kyverno's [signed annotation verification](https://kyverno.io/docs/policy-types/cluster-policy/verify-images/sigstore/) and [time comparison functions](https://kyverno.io/docs/policy-types/cluster-policy/jmespath/). Both signature binding and time validation are required: trusting an unsigned Pod expiry annotation by itself would let a deployer extend the deadline.
