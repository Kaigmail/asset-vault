"""Synthetic-only regression for production .avbak backup and restore paths."""
import io
import os
import tempfile
import unittest
from contextlib import contextmanager, ExitStack
from pathlib import Path
from unittest.mock import patch

from app import backup, db
from app.main import create_app


PASSWORD = "706194"  # Synthetic fixture, not a real vault credential.
SECRET = "synthetic-backup-value"
ORIGIN = "http://localhost:8765"


class SyntheticVaultCase(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="asset-vault-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()

    @contextmanager
    def vault(self, name):
        directory = self.root / name
        directory.mkdir()
        path = directory / "vault.db"
        with ExitStack() as stack:
            stack.enter_context(patch.multiple(db, DATA_DIR=directory, DB_PATH=path, SESSIONS={}))
            if os.name != "nt":
                # Only substitute the Windows-specific DACL adapter, not backup I/O.
                def synthetic_acl(candidate):
                    candidate = Path(candidate).resolve()
                    if not candidate.is_relative_to(directory.resolve()):
                        raise AssertionError("Refusing ACL substitute outside the synthetic vault")
                    return True

                stack.enter_context(patch.multiple(
                    backup, protect=synthetic_acl, check_permissions=synthetic_acl))
            app = create_app({"TESTING": True})
            try:
                yield app.test_client(), path
            finally:
                app.extensions["vault_operations"].close()

    def request(self, client, method, url, *, headers=None, **kwargs):
        return client.open(url, method=method, base_url=ORIGIN,
                           headers={"Origin": ORIGIN, **(headers or {})}, **kwargs)

    def unlock(self, client, *, initialize=False):
        response = self.request(client, "POST", "/api/unlock",
                                json={"password": PASSWORD, "initialize": initialize})
        self.assertEqual(response.status_code, 200, response.json)
        return {"Authorization": "Bearer " + response.json["token"]}

    def add_asset(self, client, headers, name="synthetic source"):
        body = {"name": name, "category_key": "dev",
                "fields": [{"label": "key", "value": SECRET, "sensitive": True}]}
        response = self.request(client, "POST", "/api/assets", headers=headers, json=body)
        self.assertIn(response.status_code, (200, 201), response.json)
        return response.json

    def fixture_package(self):
        with self.vault("source") as (client, source_path):
            headers = self.unlock(client, initialize=True)
            self.add_asset(client, headers)
            response = self.request(client, "GET", "/api/backup/export", headers=headers)
            self.assertEqual(response.status_code, 200)
            package = response.data
            response.close()
        source_path.unlink()  # No access to the source DB or its session during restore.
        return package

    def prepare(self, client, package, *, headers=None, password=PASSWORD):
        return self.request(client, "POST", "/api/backup/restore/prepare",
                            headers=headers, data={"backup_password": password,
                                "file": (io.BytesIO(package), "synthetic.avbak")})

    def restore_ticket(self, client):
        response = self.request(client, "GET", "/api/vault/restore-credential")
        self.assertEqual(response.status_code, 200, response.json)
        return {"X-Restore-Credential": response.json["restore_credential"]}

    def commit(self, client, prepared, *, headers=None, replace=False):
        body = {key: prepared.json[key] for key in ("operation_id", "confirmation_nonce")}
        if replace:
            body["confirm_replace"] = True
        return self.request(client, "POST", "/api/backup/restore/commit",
                            headers=headers, json=body)

    def assets(self, client, headers):
        response = self.request(client, "GET", "/api/assets", headers=headers)
        self.assertEqual(response.status_code, 200, response.json)
        return response.json


class IndependentRestore(SyntheticVaultCase):
    def test_restore_without_source_database_then_write_again(self):
        package = self.fixture_package()
        source_header, _ = backup.decrypt_package(package, PASSWORD)
        with self.vault("fresh-machine") as (client, path):
            self.assertFalse(path.exists())
            prepared = self.prepare(client, package, headers=self.restore_ticket(client))
            self.assertEqual(prepared.status_code, 200, prepared.json)
            self.assertEqual(prepared.json["mode"], "initialize_restore")
            committed = self.commit(client, prepared)
            self.assertEqual(committed.status_code, 200, committed.json)
            headers = self.unlock(client)
            assets = self.assets(client, headers)
            self.assertEqual([a["name"] for a in assets], ["synthetic source"])
            detail = self.request(client, "GET", f"/api/assets/{assets[0]['id']}",
                                  headers=headers)
            self.assertEqual(detail.json["fields"][0]["value"], SECRET)
            new = self.add_asset(client, headers, "after restore")
            self.assertEqual(new["persistence"]["change_seq"], source_header["change_seq"] + 1)
            self.assertEqual(new["backup"]["status"], "ok")

    def test_bad_credentials_or_corrupt_backup_leave_destination_untouched(self):
        package = self.fixture_package()
        with self.vault("existing") as (client, path):
            headers = self.unlock(client, initialize=True)
            self.add_asset(client, headers, "existing only")
            before = path.read_bytes()
            for data, password in [(package, "bad-password"),
                                   (package[:-1] + bytes([package[-1] ^ 1]), PASSWORD)]:
                with self.subTest(password_matches=password == PASSWORD):
                    result = self.prepare(client, data, headers=headers, password=password)
                    self.assertEqual(result.status_code, 401, result.json)
                    self.assertEqual(result.json["code"], "invalid_credentials_or_corrupt")
                    self.assertEqual(path.read_bytes(), before)

    def test_confirmed_restore_replaces_and_retains_previous_backup(self):
        package = self.fixture_package()
        with self.vault("existing") as (client, path):
            headers = self.unlock(client, initialize=True)
            self.add_asset(client, headers, "destination only")
            prepared = self.prepare(client, package, headers=headers)
            self.assertEqual(prepared.status_code, 200, prepared.json)
            self.assertEqual(prepared.json["mode"], "replace")
            self.assertEqual(prepared.json["pre_backup"]["status"], "ok")
            result = self.commit(client, prepared, headers=headers, replace=True)
            self.assertEqual(result.status_code, 200, result.json)
            headers = self.unlock(client)
            self.assertEqual([x["name"] for x in self.assets(client, headers)], ["synthetic source"])
            previous = [p for p in (path.parent / "backups").glob("*.avbak")
                        if backup.parse_package(p.read_bytes())[0]["purpose"] == "pre_restore"]
            self.assertEqual(len(previous), 1)


class BackupReadback(SyntheticVaultCase):
    def test_saved_package_preserves_snapshot_after_later_writes(self):
        with self.vault("active") as (client, path):
            headers = self.unlock(client, initialize=True)
            first = self.add_asset(client, headers)
            self.assertEqual(first["backup"]["status"], "ok", first["backup"])
            snapshot_file = next(p for p in (path.parent / "backups").glob("*.avbak")
                                 if backup.parse_package(p.read_bytes())[0]["backup_id"]
                                 == first["backup"]["backup_id"])
            raw = snapshot_file.read_bytes()
            self.assertNotIn(SECRET.encode(), raw)
            package_header, contents = backup.decrypt_package(raw, PASSWORD)
            with db.deserialize_snapshot(contents) as connection:
                self.assertEqual([r[0] for r in connection.execute("SELECT name FROM assets")],
                                 ["synthetic source"])
            self.add_asset(client, headers, "later write")
            self.assertEqual(snapshot_file.read_bytes(), raw)
            self.assertEqual(package_header["change_seq"], first["persistence"]["change_seq"])

    def test_readback_mismatch_does_not_publish_backup_or_claim_success(self):
        with self.vault("active") as (client, path):
            headers = self.unlock(client, initialize=True)
            self.add_asset(client, headers)
            directory = path.parent / "backups"
            before = {p.name: p.read_bytes() for p in directory.glob("*.avbak")}
            read_bytes = Path.read_bytes
            corrupted = []

            def tamper_readback(file):
                raw = read_bytes(file)
                if file.parent == directory and file.name.endswith(".avbak" + backup.TEMP_SUFFIX):
                    corrupted.append(file)
                    return raw[:-1] + bytes([raw[-1] ^ 1])
                return raw

            with patch.object(Path, "read_bytes", tamper_readback):
                result = self.add_asset(client, headers, "write with failed backup")
            self.assertEqual(len(corrupted), 1)
            self.assertTrue(result["persistence"]["saved"])
            self.assertEqual(result["backup"]["status"], "failed")
            self.assertEqual(result["backup"]["error_code"], "readback_mismatch")
            self.assertEqual({p.name: p.read_bytes() for p in directory.glob("*.avbak")}, before)
            self.assertFalse(list(directory.glob("*" + backup.TEMP_SUFFIX)))
