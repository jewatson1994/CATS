# Retention archive storage

Configure the destination on the server that runs storage cleanup and restores.
Choose the backend and optional prefix in the retention policy. The policy
contains no credentials, endpoint URL or mount path. A configured destination
has passed local settings checks. Verify access with a disposable archive and
restore before enabling retention on important data.

## Mounted storage or NFS

Mount a dedicated volume read-write in the worker, for example at
`/mnt/cats-archive`. Set `CATS_ARCHIVE_MOUNT` to the absolute path of an existing
directory on that volume. Keep it separate from all active job directories.
For NFS, use a subdirectory that exists only on the mounted share so a missing
mount fails closed. On Linux the filesystem must support hard links within
the archive directory for exclusive publication. Limit write access to the
worker. Symlinked paths, junctions, hard-linked source files and special files
are rejected.

## S3 or MinIO

Create a private bucket. Provide the following variables through deployment
secrets and server configuration.

| Variable | Value |
| --- | --- |
| `CATS_ARCHIVE_S3_BUCKET` | Required bucket name |
| `CATS_ARCHIVE_S3_ACCESS_KEY` | Required access key ID |
| `CATS_ARCHIVE_S3_SECRET_KEY` | Required secret key |
| `CATS_ARCHIVE_S3_SESSION_TOKEN` | Session token if using temporary credentials |
| `CATS_ARCHIVE_S3_REGION` | Signing region, defaults to `us-east-1` |
| `CATS_ARCHIVE_S3_ENDPOINT` | For MinIO or another compatible service, an HTTPS origin such as `https://minio.example.org:9000`. Leave unset for AWS S3. |
| `CATS_ARCHIVE_S3_CA_BUNDLE` | Optional absolute path to the worker's PEM trust bundle for private TLS issuers |

Custom endpoints receive path-style requests. Give the worker exclusive write
access to the archive prefix. Allow reads including HEAD, writes, deletes and
multipart uploads including aborts. The service must honor conditional writes,
return ETags and report missing objects as `NoSuchKey`. Test these operations
with the deployed identity. A permission error never counts as a missing object.

Enable bucket versioning for MinIO. Cleanup rechecks the ETag and version after
reading the object, then deletes only the verified version when a version ID is
available. This permanently removes that version and requires
`s3:DeleteObjectVersion`. Configure storage-side encryption and retention to
meet local policy. Some MinIO releases ignore `If-Match` on DELETE. With
versioning disabled on such a server, another writer could replace an object
between the final metadata check and deletion.

## Recovery and capacity

Each object is a gzip-compressed tar file under
`<prefix>/<category>/<archive-id>.tar.gz`. Keep the database records containing
the archive IDs and SHA-256 digests in your backup plan. Before moving a mount
or changing a bucket, copy the existing objects with their keys intact and
verify restores at the new location.

The worker reads back the complete compressed object and verifies its SHA-256
before returning a successful archive result. A retry of the same key succeeds
only if its bytes match. If verification fails, preserve the original workspace
and inspect the stored copy and destination settings. Deletion also verifies the
stored bytes. Restores refuse existing targets and verify a private copy before
extracting files. Restored data has owner-only permissions on Linux.

Allow space for one compressed copy in the worker's temporary directory during
S3 uploads. Restores temporarily need room for both the compressed object and
the expanded workspace on the target volume. Budget for the full read-back
traffic during archiving and archive expiry.
