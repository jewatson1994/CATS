"""Archive round-trips and failure handling, including a local HTTPS object store."""
from datetime import datetime, timedelta, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
from ipaddress import ip_address
import os
import ssl
import tarfile
import threading
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import pytest

from app import storage_archive as archive


MOUNTED = {"backend": "mounted", "prefix": "team/old"}
KEY = "scans/123"
S3 = {"backend": "s3", "prefix": "team/old", "endpoint": "http://untrusted.invalid"}


@pytest.fixture
def mount(tmp_path, monkeypatch):
    folder = tmp_path / "mount"
    folder.mkdir()
    monkeypatch.setenv("CATS_ARCHIVE_MOUNT", str(folder))
    return folder


@pytest.mark.parametrize("directory", [True, False])
def test_retry_verify_restore_delete(tmp_path, mount, directory):
    source, target = tmp_path / "source", tmp_path / "actual" / "restored"
    item = source
    if directory:
        (source / "sub" / "empty").mkdir(parents=True)
        (source / ".hidden").touch()
        item = source / "sub" / "résumé 2025"
    content = b"cat" * 10000
    item.write_bytes(content)
    digest = archive.store(MOUNTED, source, KEY)
    saved = mount / "team/old/scans/123.tar.gz"
    assert digest == hashlib.sha256(saved.read_bytes()).hexdigest()
    assert saved.stat().st_size < len(content)
    assert item.read_bytes() == content
    assert archive.store(MOUNTED, source, KEY) == digest
    item.write_bytes(b"new data")
    with pytest.raises(archive.ArchiveError, match="digest"):
        archive.store(MOUNTED, source, KEY)
    with pytest.raises(archive.ArchiveError, match="digest"):
        archive.delete(MOUNTED, KEY, "0" * 64)
    archive.restore(MOUNTED, KEY, digest, target)
    if directory:
        assert (target / "sub" / "empty").is_dir()
        assert (target / ".hidden").read_bytes() == b""
    restored = target / item.relative_to(source)
    assert restored.read_bytes() == content
    with pytest.raises(archive.ArchiveError, match="already exists"):
        archive.restore(MOUNTED, KEY, digest, target)
    assert restored.read_bytes() == content
    archive.delete(MOUNTED, KEY, digest)
    archive.delete(MOUNTED, KEY, digest)
    assert not saved.exists() and item.read_bytes() == b"new data"


def test_corruption_during_store_and_restore(tmp_path, mount, monkeypatch):
    source, target = tmp_path / "source", tmp_path / "target"
    source.write_bytes(b"record")
    original = archive._publish_file
    digests = []

    def damage(staged, path):
        original(staged, path)
        digests.append(hashlib.sha256(path.read_bytes()).hexdigest())
        path.write_bytes(b"incomplete")

    monkeypatch.setattr(archive, "_publish_file", damage)
    with pytest.raises(archive.ArchiveError, match="digest"):
        archive.store(MOUNTED, source, KEY)
    with pytest.raises(archive.ArchiveError, match="digest"):
        archive.restore(MOUNTED, KEY, digests[0], target)
    with pytest.raises(archive.ArchiveError, match="digest"):
        archive.delete(MOUNTED, KEY, digests[0])
    assert not target.exists() and source.read_bytes() == b"record"
    assert (mount / "team/old/scans/123.tar.gz").read_bytes() == b"incomplete"


@pytest.mark.parametrize("unsafe", ["..", "../file", "/etc/config", "x//y", r"a\b", "x:stream", "AUX", "z."])
def test_unsafe_key_or_prefix(mount, unsafe):
    assert not archive.describe({**MOUNTED, "prefix": unsafe})["configured"]
    with pytest.raises(archive.ArchiveError, match="key"):
        archive.delete(MOUNTED, unsafe, "a" * 64)
    assert not list(mount.iterdir())


def test_rejects_links_in_source_archive_and_restore_ancestors(tmp_path, mount):
    outside = tmp_path / "other"
    outside.mkdir()
    (outside / "untouched").write_bytes(b"original")
    source = tmp_path / "source"
    source.mkdir()
    link = source / "link"
    if os.name == "nt":
        import _winapi
        try:
            _winapi.CreateJunction(str(outside), str(link))
        except PermissionError:
            pytest.skip("This Windows account cannot create a test junction")
    else:
        link.symlink_to(outside, target_is_directory=True)
    with pytest.raises(archive.ArchiveError, match="links"):
        archive.store(MOUNTED, source, KEY)
    with pytest.raises(archive.ArchiveError, match="links"):
        archive.restore(MOUNTED, KEY, "a" * 64, link / "new")
    link.rename(mount / "team" / "unsafe")
    with pytest.raises(archive.ArchiveError, match="links"):
        archive.delete({**MOUNTED, "prefix": "team/unsafe"}, KEY, "a" * 64)
    assert list(outside.iterdir()) == [outside / "untouched"]


@pytest.mark.parametrize("name,kind", [
    ("payload/../escape", tarfile.REGTYPE), ("/absolute", tarfile.REGTYPE),
    ("payload/foo", tarfile.SYMTYPE), ("payload/foo", tarfile.LNKTYPE),
    ("payload/foo", tarfile.FIFOTYPE), ("payload", tarfile.DIRTYPE),
    ("payload/a\\b", tarfile.REGTYPE), ("payload/C:stream", tarfile.REGTYPE),
])
def test_rejects_invalid_archive_even_with_matching_digest(tmp_path, mount, name, kind):
    path = mount / "bad.tar.gz"
    with tarfile.open(path, mode="w:gz") as bundle:
        for member, flag in [("payload", tarfile.DIRTYPE), ("payload/first", tarfile.REGTYPE), (name, kind)]:
            info = tarfile.TarInfo(member)
            info.type = flag
            if flag in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                info.linkname = "../escape"
            bundle.addfile(info)
    with pytest.raises(archive.ArchiveError):
        archive.restore({"backend": "mounted"}, "bad", hashlib.sha256(path.read_bytes()).hexdigest(), tmp_path / "target")
    assert list(tmp_path.iterdir()) == [mount]


def test_only_accept_server_configuration(tmp_path, monkeypatch):
    monkeypatch.delenv("CATS_ARCHIVE_MOUNT", raising=False)
    assert not archive.describe({**MOUNTED, "mount": str(tmp_path)})["configured"]
    monkeypatch.delenv("CATS_ARCHIVE_S3_SECRET_KEY", raising=False)
    assert not archive.describe({**S3, "secret": "untrusted"})["configured"]
    monkeypatch.setenv("CATS_ARCHIVE_S3_BUCKET", "archive")
    monkeypatch.setenv("CATS_ARCHIVE_S3_ACCESS_KEY", "sample-id")
    monkeypatch.setenv("CATS_ARCHIVE_S3_SECRET_KEY", "secret")
    for endpoint in ("http://insecure", "https://user:secret@example.org", "https://example.org/path"):
        monkeypatch.setenv("CATS_ARCHIVE_S3_ENDPOINT", endpoint)
        result = archive.describe(S3)
        assert not result["configured"] and "secret" not in str(result)


@pytest.fixture
def object_store(tmp_path, monkeypatch):
    """Exercise the real SDK, TLS, signing and conditional writes without cloud credentials."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(hours=1)).not_valid_after(now + timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]), critical=False)
            .sign(key, hashes.SHA256()))
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                          serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    objects = {}
    parts = []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def reply(self, code, body=b""):
            self.send_response(code)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("ETag", '"example"')
            self.end_headers()
            self.wfile.write(body)

        def dispatch(self):
            path = urlsplit(self.path)
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            if not self.headers.get("Authorization", "").startswith("AWS4-HMAC-SHA256 Credential=sample-id/"):
                return self.reply(403)
            if self.command == "GET":
                if path.path not in objects:
                    return self.reply(404, b"<Error><Code>NoSuchKey</Code></Error>")
                return self.reply(200, objects[path.path])
            if self.command == "HEAD":
                return self.reply(200 if path.path in objects else 404)
            if self.command == "DELETE":
                if self.headers.get("If-Match") != '"example"':
                    return self.reply(412)
                objects.pop(path.path)
                return self.reply(204)
            if self.command == "POST" and path.query == "uploads":
                return self.reply(200, b"<InitiateMultipartUploadResult><UploadId>1</UploadId></InitiateMultipartUploadResult>")
            if self.command == "PUT" and "partNumber=" in path.query:
                parts.append(body)
                return self.reply(200)
            if self.headers.get("If-None-Match") != "*":
                return self.reply(400)
            if path.path in objects:
                return self.reply(412, b"<Error><Code>PreconditionFailed</Code></Error>")
            if self.command == "POST":
                objects[path.path] = b"".join(parts)
                return self.reply(200, b"<CompleteMultipartUploadResult><ETag>example</ETag></CompleteMultipartUploadResult>")
            objects[path.path] = body
            self.reply(200)

        do_GET = do_HEAD = do_PUT = do_POST = do_DELETE = dispatch

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert_path, key_path)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        monkeypatch.setenv("NO_PROXY", "localhost,127.0.0.1")
        monkeypatch.setenv("CATS_ARCHIVE_S3_ENDPOINT", f"https://127.0.0.1:{server.server_port}")
        monkeypatch.setenv("CATS_ARCHIVE_S3_CA_BUNDLE", str(cert_path))
        monkeypatch.setenv("CATS_ARCHIVE_S3_BUCKET", "archive")
        monkeypatch.setenv("CATS_ARCHIVE_S3_ACCESS_KEY", "sample-id")
        monkeypatch.setenv("CATS_ARCHIVE_S3_SECRET_KEY", "test-secret")
        try:
            yield objects
        finally:
            server.shutdown()
            thread.join()


def test_s3_roundtrip_over_tls(tmp_path, object_store):
    details = archive.describe(S3)
    assert details["configured"] and "test-secret" not in str(details)
    source, target = tmp_path / "source", tmp_path / "target"
    source.write_bytes(b"sample")
    digest = archive.store(S3, source, KEY)
    path = "/archive/team/old/scans/123.tar.gz"
    assert hashlib.sha256(object_store[path]).hexdigest() == digest
    assert archive.store(S3, source, KEY) == digest
    source.write_bytes(b"different")
    with pytest.raises(archive.ArchiveError, match="digest"):
        archive.store(S3, source, KEY)
    archive.restore(S3, KEY, digest, target)
    assert target.read_bytes() == b"sample"
    with pytest.raises(archive.ArchiveError, match="digest"):
        archive.delete(S3, KEY, "0" * 64)
    assert path in object_store
    archive.delete(S3, KEY, digest)
    archive.delete(S3, KEY, digest)
    assert not object_store


def test_s3_conditional_multipart_upload(tmp_path, object_store):
    source = tmp_path / "source"
    source.write_bytes(os.urandom(9 * 1024 * 1024))
    digest = archive.store(S3, source, KEY)
    assert hashlib.sha256(object_store["/archive/team/old/scans/123.tar.gz"]).hexdigest() == digest


def test_s3_cleanup_rechecks_unversioned_and_pins_versioned_objects(monkeypatch):
    """A compatible server may silently ignore If-Match on DELETE."""
    monkeypatch.setenv("CATS_ARCHIVE_S3_BUCKET", "archive")
    monkeypatch.setenv("CATS_ARCHIVE_S3_ACCESS_KEY", "sample-id")
    monkeypatch.setenv("CATS_ARCHIVE_S3_SECRET_KEY", "test-secret")
    verified, current, deleted = {"ETag": '"verified"'}, {"ETag": '"replacement"'}, []

    class Client:
        def close(self):
            pass

        def get_object(self, **kwargs):
            return {**verified, "Body": BytesIO(b"contents")}

        def head_object(self, **kwargs):
            return current

        def delete_object(self, **kwargs):
            deleted.append(kwargs)

    monkeypatch.setattr(archive.boto3, "client", lambda *args, **kwargs: Client())
    digest = hashlib.sha256(b"contents").hexdigest()
    with pytest.raises(archive.ArchiveError, match="changed"):
        archive.delete(S3, KEY, digest)
    verified["VersionId"] = "v1"
    current.update(verified, VersionId="v2")
    with pytest.raises(archive.ArchiveError, match="changed"):
        archive.delete(S3, KEY, digest)
    assert not deleted
    current.update(verified)
    archive.delete(S3, KEY, digest)
    assert deleted == [{"Bucket": "archive", "Key": "team/old/scans/123.tar.gz",
                        "VersionId": "v1", "IfMatch": '"verified"'}]
