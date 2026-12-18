"""Bound and protect Helm assessment values independently of chart/evidence files."""
import hashlib
import json
from io import BytesIO
from pathlib import Path

import yaml
from fastapi import HTTPException

from .helm_archives import compressed_limit
from .secrets import decrypt_secret, encrypt_secret

MAX_VALUES_BYTES = 128 * 1024
MAX_VALUES_FILES = 8
PRIVATE_INPUT = "helm-assessment-values.enc"


def archive_digest(archive):
    stream = BytesIO(archive) if isinstance(archive, bytes) else archive
    stream.seek(0, 2)
    if stream.tell() > compressed_limit():
        raise HTTPException(413, "Chart archive exceeds the configured limit")
    stream.seek(0)
    digest = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        digest.update(chunk)
    stream.seek(0)
    return digest.hexdigest()


def checked_values(documents):
    if not isinstance(documents, list) or len(documents) > MAX_VALUES_FILES + 1:
        raise HTTPException(422, "Invalid number of Helm values inputs")
    total = 0
    for document in documents:
        if not isinstance(document, str):
            raise HTTPException(422, "Helm assessment values must be YAML text")
        try:
            total += len(document.encode("utf-8"))
        except UnicodeError:
            raise HTTPException(422, "Helm values must be UTF-8 text") from None
        if total > MAX_VALUES_BYTES:
            raise HTTPException(413, "Helm assessment values exceed 128 KiB")
        try:
            depth = 0
            for index, event in enumerate(yaml.parse(document)):
                if isinstance(event, (yaml.MappingStartEvent, yaml.SequenceStartEvent)):
                    depth += 1
                elif isinstance(event, (yaml.MappingEndEvent, yaml.SequenceEndEvent)):
                    depth -= 1
                if index > 10000 or depth > 48 or isinstance(event, yaml.AliasEvent):
                    raise ValueError()
            if not isinstance(yaml.safe_load(document), dict):
                raise ValueError()
        except (ValueError, TypeError, OverflowError, RecursionError, yaml.YAMLError):
            raise HTTPException(422, "Each Helm values input must be one bounded YAML mapping without aliases") from None
    return documents


def submitted_values(text=None, uploads=()):
    """Preserve multipart order, followed by the optional inline override."""
    documents = []
    total = 0
    for upload in uploads:
        if upload == "":
            continue
        if not getattr(upload, "filename", None):
            if not getattr(upload, "file", None):
                raise HTTPException(422, "Expected a Helm values file")
            continue
        if len(documents) >= MAX_VALUES_FILES:
            raise HTTPException(422, "Upload up to eight Helm values files")
        raw = upload.file.read(MAX_VALUES_BYTES - total + 1)
        total += len(raw)
        if total > MAX_VALUES_BYTES:
            raise HTTPException(413, "Helm assessment values exceed 128 KiB")
        try:
            documents.append(raw.decode("utf-8-sig"))
        except UnicodeError:
            raise HTTPException(422, "Helm values files must be UTF-8 text") from None
    if text is not None and (not isinstance(text, str) or text.strip()):
        documents.append(text)
    return checked_values(documents)


def sealed_values(identity, documents):
    try:
        return encrypt_secret(json.dumps([identity, checked_values(documents)], ensure_ascii=False))
    except ValueError:
        raise HTTPException(503, "Helm assessment values storage requires a configured encryption key") from None


def open_values(identity, ciphertext):
    try:
        bound, values = json.loads(decrypt_secret(ciphertext))
        if bound != identity or not values:
            raise ValueError()
        return checked_values(values)
    except (ValueError, TypeError, HTTPException):
        raise ValueError("Saved Helm assessment values are unavailable") from None


def save_job_values(directory: Path, job_id, documents):
    if documents:
        (directory / PRIVATE_INPUT).write_text(sealed_values(job_id, documents), encoding="ascii")


def load_job_values(directory: Path, job_id):
    return open_values(job_id, (directory / PRIVATE_INPUT).read_text(encoding="ascii"))
