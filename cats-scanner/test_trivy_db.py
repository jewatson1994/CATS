"""Release builds use only fresh native Trivy data, even with a local seed."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch


trivy = runpy.run_path(str(Path(__file__).with_name("catscan-trivy-db")))


def seed(db, *, age=0, schema=2):
    db.mkdir(parents=True)
    updated = datetime.now(timezone.utc) - timedelta(hours=age)
    (db / "trivy.db").write_bytes(b"test fixture")
    (db / "metadata.json").write_text(json.dumps({
        "Version": schema, "UpdatedAt": updated.isoformat(),
        "DownloadedAt": datetime.now(timezone.utc).isoformat(),
    }))


class TrivyDBTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.cache = Path(root.name) / "out"
        self.local = Path(root.name) / "local" / "db"

    def test_release_ignores_local_db_and_retries_stale_download_in_empty_cache(self):
        seed(self.local)
        repositories = []

        def download(command, check):
            self.assertTrue(check)
            self.assertIn("--download-db-only", command)
            stage = Path(command[command.index("--cache-dir") + 1])
            self.assertEqual(list(stage.iterdir()), [])
            repositories.append(command[command.index("--db-repository") + 1])
            seed(stage / "db", age=72 if len(repositories) == 1 else 1)

        with patch("subprocess.run", side_effect=download):
            trivy["prepare"](self.cache, self.local, "run-123")
        self.assertEqual(repositories, ["ghcr.io/aquasecurity/trivy-db:2", "mirror.gcr.io/aquasec/trivy-db:2"])
        self.assertEqual(list(self.cache.iterdir()), [self.cache / "db"])
        trivy["validate"](self.cache / "db", fresh=True)

    def test_failed_release_never_uses_local_db(self):
        seed(self.local)
        with patch("subprocess.run", side_effect=subprocess.CalledProcessError(1, "trivy")):
            with self.assertRaisesRegex(ValueError, "no fresh Trivy DB"):
                trivy["prepare"](self.cache, self.local, "run-123")
        self.assertFalse((self.cache / "db").exists())

    def test_disconnected_mode_permits_older_seed_but_fresh_check_rejects_it(self):
        seed(self.local, age=72)
        with patch("subprocess.run") as download:
            trivy["prepare"](self.cache, self.local, None)
        download.assert_not_called()
        with self.assertRaisesRegex(ValueError, "release window"):
            trivy["check"](self.cache, fresh=True)

    def test_invalid_schema_future_timestamp_or_empty_database(self):
        seed(self.local, schema=1)
        seed(self.cache / "db", age=-1)
        with self.assertRaisesRegex(ValueError, "schema 2"):
            trivy["validate"](self.local, fresh=True)
        with self.assertRaisesRegex(ValueError, "release window"):
            trivy["validate"](self.cache / "db", fresh=True)
        (self.local / "trivy.db").write_bytes(b"")
        with self.assertRaisesRegex(ValueError, "trivy.db"):
            trivy["validate"](self.local, fresh=True)

    def test_probe_must_return_findings_without_updates(self):
        seed(self.cache / "db")
        with patch("subprocess.check_output", return_value=b'{"Results": []}') as probe:
            with self.assertRaisesRegex(ValueError, "no findings"):
                trivy["check"](self.cache, fresh=True)
        for flag in ("--offline-scan", "--skip-db-update", "--skip-java-db-update", "--skip-check-update"):
            self.assertIn(flag, probe.call_args.args[0])
