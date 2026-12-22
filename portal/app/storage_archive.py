"""Immutable, verified retention archives. The caller owns live paths and DB commits."""
from __future__ import annotations

from contextlib import closing, contextmanager
import gzip
import hashlib
import os
from pathlib import Path, PureWindowsPath
import re
import shutil
import stat
import tarfile
import tempfile
from urllib.parse import urlsplit

import boto3
from boto3.s3.transfer import TransferConfig
from botocore.config import Config
from botocore.exceptions import ClientError


class ArchiveError(RuntimeError):
    """An archive operation failed. Messages are safe to display to administrators."""


@contextmanager
def _operation(action):
    try:
        yield
    except ArchiveError:
        raise
    except Exception:
        # SDK/OS errors may contain server settings, paths, keys or request details.
        raise ArchiveError(f"Could not {action} the archive. Check storage access and integrity.") from None


def _key(value: str) -> str:
    if (not isinstance(value, str) or len(value) > 512
            or any(not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,159}", part)
                   or part.endswith(".") or PureWindowsPath(part).is_reserved()
                   for part in value.split("/"))):
        raise ArchiveError("Invalid archive key or prefix.")
    return value


def _inspect(path: Path):
    info = path.lstat()
    if (stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or not (stat.S_ISDIR(info.st_mode) or (stat.S_ISREG(info.st_mode) and info.st_nlink == 1))):
        raise ArchiveError("Archive paths must contain only regular files and directories without links.")
    return info


def _directory(path: Path, *, create=False):
    if ".." in path.parts:
        raise ArchiveError("Invalid archive directory.")
    for folder in [*reversed(path.parents), path]:
        try:
            info = _inspect(folder)
        except FileNotFoundError:
            if not create:
                raise
            folder.mkdir(mode=0o700, exist_ok=True)
            info = _inspect(folder)
        if not stat.S_ISDIR(info.st_mode):
            raise ArchiveError("Invalid archive directory.")


def _unchanged(before, after):
    return (os.path.samestat(before, after) and before.st_size == after.st_size
            and before.st_mtime_ns == after.st_mtime_ns)


@contextmanager
def _reader(path: Path):
    info = _inspect(path)
    if not stat.S_ISREG(info.st_mode):
        raise ArchiveError("Expected an archive file.")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if not os.path.samestat(info, os.fstat(stream.fileno())):
            raise ArchiveError("Archive file changed during access.")
        yield stream, info


def _publish_file(source, target):
    # Windows rename already fails if a target exists. POSIX rename can replace it.
    if os.name == "nt":
        source.rename(target)
    else:
        os.link(source, target)


class _Mounted:
    def __init__(self):
        self.root = Path(os.getenv("CATS_ARCHIVE_MOUNT", ""))
        if not self.root.is_absolute() or not self.root.name:
            raise ArchiveError("Set CATS_ARCHIVE_MOUNT to a dedicated absolute archive directory.")
        try:
            _directory(self.root)
        except OSError:
            raise ArchiveError("CATS_ARCHIVE_MOUNT must be an existing accessible directory.") from None

    def staging(self, name):
        folder = (self.root / name).parent
        _directory(folder, create=True)
        return folder

    def publish(self, name, archive):
        # Atomic publication fails if another worker won the race.
        _directory((self.root / name).parent)
        try:
            _publish_file(archive, self.root / name)
        except FileExistsError:
            pass  # Always compare persisted bytes, including on a retry.

    @contextmanager
    def read(self, name):
        path = self.root / name
        _directory(path.parent)
        with _reader(path) as result:
            yield result

    def remove(self, name, version):
        path = self.root / name
        _directory(path.parent)
        if not _unchanged(version, _inspect(path)):
            raise ArchiveError("Archive changed during cleanup.")
        path.unlink()


def _exclusive(params, **kwargs):
    params["IfNoneMatch"] = "*"


class _S3:
    def __init__(self):
        self.bucket = os.getenv("CATS_ARCHIVE_S3_BUCKET", "")
        access = os.getenv("CATS_ARCHIVE_S3_ACCESS_KEY")
        secret = os.getenv("CATS_ARCHIVE_S3_SECRET_KEY")
        if not self.bucket or not access or not secret:
            raise ArchiveError("Set the archive S3 bucket, access key and secret key on the server.")
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", self.bucket) or ".." in self.bucket:
            raise ArchiveError("Invalid archive S3 bucket name.")
        endpoint = os.getenv("CATS_ARCHIVE_S3_ENDPOINT") or None
        if endpoint:
            url = urlsplit(endpoint)
            if (url.scheme != "https" or not url.hostname or url.username is not None
                    or url.path not in ("", "/") or url.query or url.fragment or url.port == 0):
                raise ArchiveError("The archive S3 endpoint must be an HTTPS origin.")
        ca = os.getenv("CATS_ARCHIVE_S3_CA_BUNDLE")
        if ca and not (Path(ca).is_absolute() and Path(ca).is_file()):
            raise ArchiveError("Set the archive S3 CA bundle to an existing absolute file.")
        self.options = dict(
            aws_access_key_id=access, aws_secret_access_key=secret,
            aws_session_token=os.getenv("CATS_ARCHIVE_S3_SESSION_TOKEN") or None,
            region_name=os.getenv("CATS_ARCHIVE_S3_REGION") or "us-east-1",
            endpoint_url=endpoint, verify=ca or True,
            config=Config(signature_version="s3v4", ignore_configured_endpoint_urls=True,
                          s3={"addressing_style": "path" if endpoint else "auto"},
                          request_checksum_calculation="when_required",
                          connect_timeout=5, read_timeout=60, retries={"total_max_attempts": 3}),
        )

    def staging(self, name):
        return None  # S3 uploads use a private directory on local temporary storage.

    def publish(self, name, archive):
        with closing(boto3.client("s3", **self.options)) as client, archive.open("rb") as stream:
            # TransferManager does not accept IfNoneMatch in ExtraArgs. Apply it at
            # the two publication points, including multipart uploads of large blobs.
            for operation in ("PutObject", "CompleteMultipartUpload"):
                client.meta.events.register(f"before-parameter-build.s3.{operation}", _exclusive)
            try:
                client.upload_fileobj(stream, self.bucket, name,
                                      Config=TransferConfig(use_threads=False, preferred_transfer_client="classic"))
            except ClientError as error:
                if error.response["ResponseMetadata"]["HTTPStatusCode"] != 412:
                    raise

    @contextmanager
    def read(self, name):
        with closing(boto3.client("s3", **self.options)) as client:
            try:
                response = client.get_object(Bucket=self.bucket, Key=name)
            except ClientError as error:
                if error.response["Error"]["Code"] == "NoSuchKey":
                    raise FileNotFoundError from None
                raise
            with response["Body"] as stream:
                yield stream, (response["ETag"], response.get("VersionId"))

    def remove(self, name, version):
        with closing(boto3.client("s3", **self.options)) as client:
            # Some MinIO releases ignore If-Match on DELETE. Recheck after the
            # potentially long digest read and pin the exact version if supplied.
            obj = {"Bucket": self.bucket, "Key": name}
            head = client.head_object(**obj)
            if (head["ETag"], head.get("VersionId")) != version:
                raise ArchiveError("Archive changed during cleanup.")
            etag, version_id = version
            if version_id and version_id != "null":
                obj["VersionId"] = version_id
            client.delete_object(**obj, IfMatch=etag)


def _destination(config):
    backend = config.get("backend")
    prefix = config.get("prefix", "")
    if backend not in ("mounted", "s3"):
        raise ArchiveError("Select mounted or S3 archive storage.")
    if prefix != "":
        _key(prefix)
    return (_Mounted() if backend == "mounted" else _S3()), prefix


def describe(config: dict) -> dict:
    """Check local configuration without contacting S3 or exposing credentials."""
    result = {"backend": config.get("backend"), "prefix": config.get("prefix", "")}
    try:
        with _operation("configure"):
            _destination(config)
    except ArchiveError as error:
        return {**result, "configured": False, "detail": str(error)}
    return {**result, "configured": True, "detail": "Archive storage is configured."}


def _object(config, key):
    storage, prefix = _destination(config)
    name = "/".join(filter(None, (prefix, _key(key)))) + ".tar.gz"
    if len(name) > 1024:
        raise ArchiveError("Archive key and prefix are too long.")
    return storage, name


def _parts(name):
    parts = name.split("/")
    if (parts[0] != "payload" or any(
            not part or part in (".", "..") or "\\" in part or ":" in part or "\0" in part
            or part.endswith((".", " ")) or PureWindowsPath(part).is_reserved() for part in parts)):
        raise ArchiveError("Unsafe path in archive.")
    return parts


def _pack(source, archive):
    digest = hashlib.sha256()

    class Writer:
        # Hash bytes as we emit them, before they reach the mounted filesystem.
        def write(self, data):
            digest.update(data)
            return output.write(data)

    def add(path, name):
        _parts(name)
        before = _inspect(path)
        header = tarfile.TarInfo(name)
        if stat.S_ISDIR(before.st_mode):
            header.type, header.mode = tarfile.DIRTYPE, 0o700
            bundle.addfile(header)
            for child in sorted(path.iterdir()):
                add(child, f"{name}/{child.name}")
        else:
            header.size = before.st_size
            header.mode = 0o700 if before.st_mode & stat.S_IXUSR else 0o600
            with _reader(path) as (stream, _):
                bundle.addfile(header, stream)
        if not _unchanged(before, _inspect(path)):
            raise ArchiveError("The archive source changed while it was being copied.")

    # Fixed names, order and gzip timestamp make retries reproduce identical bytes.
    with archive.open("xb") as output:
        with gzip.GzipFile(filename="", fileobj=Writer(), mode="wb", mtime=0, compresslevel=6) as compressed:
            with tarfile.open(fileobj=compressed, mode="w|") as bundle:
                add(source, "payload")
        output.flush()
        os.fsync(output.fileno())
    return digest.hexdigest()


def _verified(storage, name, digest, destination=None):
    if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
        raise ArchiveError("Invalid archive digest.")
    check = hashlib.sha256()
    with storage.read(name) as (stream, version):
        while chunk := stream.read(1024 * 1024):
            check.update(chunk)
            if destination is not None:
                destination.write(chunk)
    if check.hexdigest() != digest:
        raise ArchiveError("Archive digest mismatch. The stored copy could not be verified.")
    return version


def store(config: dict, source: Path, key: str) -> str:
    """Publish once and return the compressed SHA-256 only after full read-back."""
    with _operation("store"):
        storage, name = _object(config, key)
        source = Path(source)
        if not source.is_absolute() or not source.name or source.name == "..":
            raise ArchiveError("Invalid archive source.")
        _directory(source.parent)
        _inspect(source)
        if isinstance(storage, _Mounted) and (
                source.is_relative_to(storage.root) or storage.root.is_relative_to(source)):
            raise ArchiveError("Live and mounted archive storage must be separate.")
        with tempfile.TemporaryDirectory(dir=storage.staging(name)) as folder:
            path = Path(folder) / "archive"
            if path.is_relative_to(source):
                raise ArchiveError("Archive staging must be separate from the live source.")
            digest = _pack(source, path)
            storage.publish(name, path)
        _verified(storage, name, digest)
        return digest


def _unpack(archive, root):
    archive.seek(0)
    with gzip.GzipFile(fileobj=archive, mode="rb") as compressed:
        with tarfile.open(fileobj=compressed, mode="r|") as bundle:
            for member in bundle:
                path = root.joinpath(*_parts(member.name))
                # Explicit parents and exclusive creates reject duplicate entries.
                if member.isdir() and member.size == 0:
                    path.mkdir(mode=0o700)
                elif member.type == tarfile.REGTYPE and not member.sparse and member.size >= 0:
                    with bundle.extractfile(member) as reader, path.open("xb") as writer:
                        shutil.copyfileobj(reader, writer, length=1024 * 1024)
                    path.chmod(0o700 if member.mode & stat.S_IXUSR else 0o600)
                else:
                    raise ArchiveError("Unsupported archive member.")
        while compressed.read(1024 * 1024):
            pass  # Reach the gzip trailer to verify its CRC before publication.


def restore(config: dict, key: str, digest: str, target: Path) -> None:
    """Verify a private copy before decoding. Publish only a complete, new target."""
    with _operation("restore"):
        storage, name = _object(config, key)
        target = Path(target)
        if not target.is_absolute() or not target.name or target.name == ".." or (
                isinstance(storage, _Mounted) and target.is_relative_to(storage.root)):
            raise ArchiveError("Invalid archive restore target.")
        _directory(target.parent, create=True)
        if os.path.lexists(target):
            raise ArchiveError("The archive restore target already exists.")
        with tempfile.TemporaryDirectory(dir=target.parent) as folder:
            root = Path(folder)
            with tempfile.TemporaryFile(dir=root) as archive:
                _verified(storage, name, digest, archive)
                _unpack(archive, root)
            payload = root / "payload"
            if os.path.lexists(target):
                raise ArchiveError("The archive restore target already exists.")
            if payload.is_dir():
                payload.rename(target)
            else:
                _publish_file(payload, target)


def delete(config: dict, key: str, digest: str) -> None:
    """Forget an absent object or remove exactly the copy verified by its digest."""
    with _operation("delete"):
        storage, name = _object(config, key)
        try:
            version = _verified(storage, name, digest)
            storage.remove(name, version)
        except FileNotFoundError:
            pass
