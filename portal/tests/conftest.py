"""Configure the disposable test database before application modules are imported."""
import os

# CATS_TEST_DATABASE_URL runs selected suites against a disposable PostgreSQL
# database (it is dropped and recreated by the tests).
os.environ["DATABASE_URL"] = os.environ.get("CATS_TEST_DATABASE_URL", "sqlite://")
os.environ["PIPELINE_API_TOKEN"] = "test-token"
os.environ["CATS_BOOTSTRAP_USERNAME"] = "admin"
os.environ["CATS_BOOTSTRAP_PASSWORD"] = "test-password-long"
os.environ["SESSION_COOKIE_SECURE"] = "false"
os.environ["CATS_DEPLOYMENT_VALIDATION_ENABLED"] = "false"


import pytest

@pytest.fixture(autouse=True)
def stub_packaged_intelligence_startup(monkeypatch):
    # TestClient exercises the production lifespan hook without importing the
    # entire release corpus for every unrelated route test. Loader tests call
    # their explicitly imported real installer with signed temporary packages.
    import app.embedded_intelligence as embedded
    monkeypatch.setattr(embedded, 'install_package', lambda *args, **kwargs: 'test_startup_stub')


@pytest.fixture
def scanner_process(monkeypatch, tmp_path):
    """Model an exited runner without signaling any real process group."""
    import signal
    from app import scan_worker

    for tool, relative in (("GRYPE", "6/vulnerability.db"), ("TRIVY", "db/trivy.db")):
        source = tmp_path / tool
        (source / relative).parent.mkdir(parents=True)
        (source / relative).write_bytes(b"test intelligence")
        monkeypatch.setenv(f"CATS_SCAN_{tool}_SOURCE", str(source))

    class ExitedScanner:
        pid = 12345
        returncode = 0
        stopped = False

        def poll(self):
            return self.returncode

    if os.name != "nt":
        def stop_group(pid, sig):
            assert pid == ExitedScanner.pid and sig == signal.SIGKILL
            ExitedScanner.stopped = True

        monkeypatch.setattr(scan_worker.os, "killpg", stop_group)
    return ExitedScanner
