"""Scanner failures identify their stage without disclosing input or cache paths."""
import errno
import json
import os
from pathlib import Path

import pytest

from app import rendering, scanner_actions as actions
from app.scanner_errors import scanner_failure_detail


SECRET = "SCANNER_STAGE_SECRET_CANARY_8f31"


@pytest.fixture(autouse=True)
def stub_packaged_intelligence_startup():
    # These action tests only need the standard-library scanner implementation.
    pass


@pytest.fixture
def inputs(tmp_path):
    sbom = tmp_path / "inventory.json"
    sbom.write_text('{"artifacts":[],"source":{"type":"directory"}}')
    database = tmp_path / ("database-" + SECRET)
    database.mkdir()
    (database / "vulnerability.db").write_bytes(b"retained database")
    return sbom, database


def assert_safe_failure(error, reason, stage, tmp_path):
    assert error.scanner_stage == stage
    detail = scanner_failure_detail(error)
    assert f"[{reason}]" in detail
    assert "Scanner stage: " in detail
    assert SECRET not in detail
    assert str(tmp_path) not in detail
    assert "Scanner stderr" not in detail


def test_image_log_link_is_copied_without_stat_of_its_target(tmp_path, monkeypatch):
    image = tmp_path / "image"
    image.mkdir()
    log = image / "access.log"
    try:
        log.symlink_to("/dev/stdout")
    except OSError:
        pytest.skip("Creating file symlinks is unavailable")
    original_stat = os.stat

    def guarded_stat(path, *args, **kwargs):
        if not isinstance(path, int) and Path(path) == log and kwargs.get("follow_symlinks", True):
            pytest.fail("Image links must not resolve against the broker filesystem")
        return original_stat(path, *args, **kwargs)

    monkeypatch.setattr(os, "stat", guarded_stat)
    target = tmp_path / "staged"
    rendering._copy_action_tree(image, target)
    assert os.readlink(target / log.name) == os.readlink(log)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="Requires POSIX pipes")
def test_image_link_to_pipe_preserved_but_real_pipe_rejected(tmp_path):
    image = tmp_path / "image"
    image.mkdir()
    pipe = tmp_path / "broker-pipe"
    os.mkfifo(pipe)
    (image / "access.log").symlink_to(pipe)
    target = tmp_path / "staged"
    rendering._copy_action_tree(image, target)
    assert (target / "access.log").readlink() == pipe
    os.mkfifo(image / "pipe")
    with pytest.raises(rendering.RendererError, match="Unsupported scanner input file type"):
        rendering._copy_action_tree(image, tmp_path / "rejected")


@pytest.mark.parametrize("failure_errno,reason", [
    (errno.ENOSPC, "disk_space_exhausted"),
    (errno.EACCES, "file_access_denied"),
])
def test_database_copy_failure_preserves_cause_before_native_execution(
        inputs, tmp_path, monkeypatch, failure_errno, reason):
    sbom, database = inputs
    copied = []
    monkeypatch.setattr(rendering, "PLATFORM", "linux")
    monkeypatch.setattr(rendering, "_effective_uid", lambda: 10002)
    monkeypatch.setattr(rendering, "_execute", lambda *args, **kwargs: pytest.fail("Scanner must not start"))

    def fail_copy(source, destination, **kwargs):
        copied.append(source)
        raise OSError(failure_errno, SECRET, str(source))

    # Exercise real staging so filesystem errno survives until error reporting.
    monkeypatch.setattr(rendering.shutil, "copy2", fail_copy)
    report = tmp_path / "report.json"
    with pytest.raises(rendering.RendererError) as caught:
        actions.scan_sbom(sbom, report, database=database)

    assert len(copied) == 1
    assert not report.exists()
    assert not report.with_suffix(".binding").exists()
    assert_safe_failure(caught.value, reason, "database_staging", tmp_path)


def test_database_directory_access_failure_preserves_cause(inputs, tmp_path, monkeypatch):
    _, database = inputs
    nested = database / "6"
    nested.mkdir()
    original_scandir = rendering.os.scandir
    monkeypatch.setattr(rendering, "_effective_uid", lambda: 10003)

    def denied_scandir(path):
        if not isinstance(path, int) and Path(path) == nested:
            raise PermissionError(errno.EACCES, SECRET, str(path))
        return original_scandir(path)

    monkeypatch.setattr(rendering.os, "scandir", denied_scandir)
    with pytest.raises(rendering.RendererError) as caught:
        with rendering._staged_identity(tmp_path, {}, {database: "/cache/grype"}):
            pytest.fail("Unreadable database must not reach the scanner")

    assert_safe_failure(caught.value, "file_access_denied", "database_staging", tmp_path)


def test_database_directory_creation_failure_preserves_cause(inputs, tmp_path, monkeypatch):
    _, database = inputs
    original_mkdir = Path.mkdir
    monkeypatch.setattr(rendering, "_effective_uid", lambda: 10003)

    def full_disk(path, *args, **kwargs):
        if path.name == "write-0":
            raise OSError(errno.ENOSPC, SECRET, str(path))
        return original_mkdir(path, *args, **kwargs)

    monkeypatch.setattr(Path, "mkdir", full_disk)
    with pytest.raises(rendering.RendererError) as caught:
        with rendering._staged_identity(tmp_path, {}, {database: "/cache/grype"}):
            pytest.fail("Failed database staging must not reach the scanner")

    assert_safe_failure(caught.value, "disk_space_exhausted", "database_staging", tmp_path)


def test_malformed_provenance_is_classified_before_native_execution(inputs, tmp_path, monkeypatch):
    sbom, database = inputs
    sbom.with_suffix(".provenance").write_text('{"private":"' + SECRET)
    monkeypatch.setattr(actions, "offline_runner", lambda *args, **kwargs: pytest.fail("Scanner must not start"))

    with pytest.raises(rendering.RendererError) as caught:
        actions.scan_sbom(sbom, tmp_path / "report.json", database=database)

    assert_safe_failure(caught.value, "invalid_scanner_input", "input_validation", tmp_path)


def test_database_change_between_fixed_and_full_scans_discards_pair(inputs, tmp_path, monkeypatch):
    sbom, database = inputs
    fixed, full = tmp_path / "fixed.json", tmp_path / "full.json"
    outputs = (fixed, full, fixed.with_suffix(".binding"), full.with_suffix(".binding"))
    for output in outputs:
        output.write_text("stale evidence")
    calls = []

    def run(tool, args, cwd, **kwargs):
        calls.append("--only-fixed" in args)
        return {"stdout": json.dumps({"matches": []}), "version": "test-grype"}

    original_scan = actions.scan_sbom

    def change_between_passes(*args, **kwargs):
        report = original_scan(*args, **kwargs)
        if kwargs["only_fixed"]:
            (database / "vulnerability.db").write_bytes(b"replacement database")
        return report

    monkeypatch.setattr(actions, "offline_runner", run)
    monkeypatch.setattr(actions, "scan_sbom", change_between_passes)
    with pytest.raises(rendering.RendererError) as caught:
        actions.scan_sbom_evidence(sbom, fixed, full, database=database)

    assert calls == [True, False]
    assert not any(path.exists() for path in outputs)
    assert_safe_failure(caught.value, "scanner_database_changed", "evidence_validation", tmp_path)


def test_unexpected_evidence_error_reports_stage_without_exception_text(inputs, tmp_path, monkeypatch):
    sbom, database = inputs
    monkeypatch.setattr(actions, "offline_runner", lambda *args, **kwargs: {
        "stdout": '{"matches":[]}', "version": "test-grype"})

    def unexpected_validation_failure(*args, **kwargs):
        raise ValueError(f"Unexpected private evidence {SECRET} at {tmp_path}")

    monkeypatch.setattr(actions, "_json_output", unexpected_validation_failure)
    with pytest.raises(ValueError) as caught:
        actions.scan_sbom(sbom, tmp_path / "report.json", database=database)

    assert_safe_failure(caught.value, "scanner_failed", "evidence_validation", tmp_path)


def test_unknown_stage_label_is_not_published():
    error = ValueError(SECRET)
    error.scanner_stage = SECRET

    detail = scanner_failure_detail(error)

    assert "[scanner_failed]" in detail
    assert "Scanner stage:" not in detail
    assert SECRET not in detail
