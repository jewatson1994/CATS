# Job storage and retention

Open **Settings → Storage** as a global administrator on the main deployment. You can also set retention during **Initial setup → Review → Job retention and optional archiving**.

## Before upgrading

1. Back up the database and job volumes. Confirm you can recover any data that has a mandatory retention period.
2. Use a CATS image built from this revision together with the corresponding main or local Compose template. The image includes the worker and its S3 client. For a source install, update the portal requirements and rebuild the frontend. An older image does not include the new worker.
3. Review the defaults below **before starting the worker**. The first scheduled run is a preview. If it fails or is incomplete, the scheduler retries the preview before enabling automatic cleanup. Later scheduled runs apply the policy automatically, including to existing jobs. If you need more time, leave the new `cleanup-worker` service stopped while configuring the portal. To connect an archive, prepare its destination before starting the worker. Use **Keep** for affected categories until you can test the archive.
4. Start the updated services using the deployment's existing project name, environment file and security overlays. Keep all existing volume names. Verify that **Storage** shows a recent worker check-in. The worker waits for the portal to initialize the schema on first installation. It then runs independently of the web server.
5. In **Retention rules**, select an action and number of days per category. Save. In **Overview**, select **Preview cleanup**. Check protected counts, eligible sizes and **Largest job files**. Preview reads the current state. It does not pause the scheduler or reserve those files.
6. For immediate cleanup, choose **Run cleanup** and confirm. Review **Run history** for partial runs and errors. Preview again to update the size estimates. The estimates count logical file bytes. Shared volumes, compression, open files and other applications can affect the change in free space.

## Defaults

The initial action is **Delete**. **Archive first** stores a verified compressed copy before local removal. **Keep** exempts a category from automatic expiry. Stored archives can be kept or deleted. Day values range from 1 to 3,650.

| Category | Days | What can expire |
| --- | ---: | --- |
| Public scans | 3 | Completed standalone scan workspaces |
| Failed or cancelled scans | 1 | Unlinked standalone workspaces |
| Abandoned staging files | 1 | Recognized, inactive staging paths without protected output |
| Generated downloads | 1 | Generated ZIPs and inactive export files |
| Service scans | 30 | Inactive workspaces without retained references |
| Patch jobs | 7 | Finished patch workspaces without active work or remediation dependencies |
| Remediation | 14 | Eligible undelivered workspaces without approval, delivery, signing or verification dependencies |
| Discovery | 7 | Render cache files after related discovery jobs finish |
| Standalone scan history | 90 | Eligible public status and attempt records once files and dependent archives are gone |
| Stored archives | 365 | Verified archived objects and receipts, measured from creation or restore |

An existing `CATS_SCAN_RETENTION_DAYS` seeds the public window on first initialization. After that the saved policy controls it. The worker uses the later of job completion and file modification time for completed workspaces. Restoring a workspace restarts its local retention window. Generated downloads may have separate access deadlines.

CATS skips active work, retained service evidence, approvals, release documents and referenced scans. It does not purge the audit trail, POA&Ms, registry images, databases, backups or arbitrary files on the host. When the history rule is **Delete**, finished cleanup run records also expire after that window. Raw discovery inputs still follow their separate expiry and privacy rules.

Standalone history archives keep the job ID, owner ID when known, status, timestamps and attempt count. Restoring history does not recover inputs, individual attempts, result files or access tokens. **Jobs** hides links to expired results. The original owner can view the restored summary. For anonymous scans and older archives without an owner, only storage administrators can view that summary. If a scan is older than the recent jobs list, use `GET /api/v1/jobs/scan:<job-id>` while signed in.

## Disk pressure

The standard schedule is hourly, adjustable from 5 to 1,440 minutes. The highest utilization across managed job volumes drives the following defaults.

| Usage | Response |
| --- | --- |
| 75% | Show a warning on Storage |
| 85% | Check for eligible files every five minutes |
| 90% | Also pause new large jobs, including scans, patches, exports, discovery and remediation |
| 95% | Check every minute while the pause remains in effect |

Use four increasing percentages. Jobs resume admission when usage falls below the pause limit. CATS does not shorten retention periods or delete protected work in an emergency. A full disk can prevent database writes or startup. If eligible jobs cannot free enough space, expand the volume or move unrelated data through its normal backup process. Keep the portal database separate from a large intelligence import.

## Optional archives

Use [archive storage setup](storage-archive.md) for access requirements and recovery. For a mounted share, mount it on the Docker host first and pre-create a private directory on that share. Example values for the template environment file are

```dotenv
CATS_ARCHIVE_SOURCE=/mnt/cats-volume
CATS_ARCHIVE_MOUNT=/data/archive/job-archives
CATS_ARCHIVE_STAGING=/mnt/cats-scratch
```

Here `/mnt/cats-volume/job-archives` must exist on the share. Keep the underlying host mountpoint empty so an unmounted share cannot silently fill the system disk. `CATS_ARCHIVE_STAGING` is optional working space. The default is a Docker volume. Use a separate volume with enough room for the largest compressed job when space is tight. Check the worker's write access, especially on NFS.

For object storage, set the worker's S3 variables instead. If using a private CA, mount the PEM file read-only on the cleanup worker through a Compose override and set the CA path inside that container. Recreate the worker after changing environment values. Protect the environment file. In **Retention rules**, choose **Archive first**, select the storage type and prefix, and save. A configured destination indicates local settings are present. Verify an actual write and restore on disposable data before relying on it.

Use **Archives → Restore** to recover to the original path. CATS verifies the digest, refuses to overwrite existing data and checks for active work. Restored exports still require the original owner's current permissions. Keep the database receipts and archive objects together in disaster recovery plans. If archive verification fails, inspect the run details and destination before retrying. If cleanup was interrupted after verification, check the original path and receipt before attempting recovery.

## Deployment notes

The templates set `CATS_STORAGE_WORKER_ENABLED=true` for participating services. This transfers expiry from the legacy cleaners and enables disk checks. Custom deployments must run `python -m app.cleanup_worker` with the same database and shared job roots as the portal. The supplied templates restrict the worker to its job and archive volumes. Do not run it against replicas or add separate deletion scripts to those volumes.
