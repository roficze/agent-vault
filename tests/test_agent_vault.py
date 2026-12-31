"""Unit and optional live integration tests for agent-vault."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import os
import plistlib
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TOOL_PATH = Path(__file__).resolve().parent.parent / "agent-vault"


def load_agent_vault():
    loader = importlib.machinery.SourceFileLoader("agent_vault", str(TOOL_PATH))
    spec = importlib.util.spec_from_loader("agent_vault", loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["agent_vault"] = mod
    loader.exec_module(mod)
    return mod


av = load_agent_vault()


class FakeBackend(av.DiskImageBackend):
    """In-memory mock of macOS diskutil/hdiutil for deterministic unit testing."""

    def __init__(self) -> None:
        super().__init__(prefer_diskutil_image=True)
        self.passwords: dict[Path, bytes] = {}
        self.attached: dict[Path, av.AttachedImage] = {}
        self.compacted: list[Path] = []
        self.fail_detach = False
        self.fail_attach_after_create = False

    def list_attached(self) -> list[av.AttachedImage]:
        return list(self.attached.values())

    def create_sparsebundle(self, *, bundle: Path, size: str, volname: str, passphrase: bytes) -> None:
        bundle.mkdir(mode=0o700)
        (bundle / "Info.plist").write_text(f"<plist>{volname}:{size}</plist>", encoding="utf-8")
        self.passwords[bundle.resolve()] = passphrase

    def attach(
        self,
        *,
        bundle: Path,
        mountpoint: Path,
        passphrase: bytes,
        read_only: bool = False,
    ) -> av.AttachedImage:
        if self.fail_attach_after_create:
            raise av.VaultError("Simulated attach failure")
        resolved = bundle.resolve()
        if self.passwords.get(resolved) != passphrase:
            raise av.VaultError("Incorrect passphrase.", exit_code=2)
        item = av.AttachedImage(
            image_path=resolved,
            dev_entry="/dev/disk99",
            mount_point=mountpoint.resolve(),
        )
        self.attached[resolved] = item
        return item

    def detach(self, attached: av.AttachedImage, *, force: bool = False) -> None:
        if self.fail_detach and not force:
            raise av.VaultError("Failed to close vault: Resource busy")
        self.attached.pop(attached.image_path, None)
        # Simulate unmounting an APFS volume: files written to the mounted FS vanish from the host dir
        if attached.mount_point is not None and attached.mount_point.is_dir():
            for child in list(attached.mount_point.iterdir()):
                if child.is_dir() and not child.is_symlink():
                    shutil.rmtree(child)
                else:
                    child.unlink()

    def compact(self, bundle: Path, *, passphrase: bytes) -> None:
        if self.passwords.get(bundle.resolve()) != passphrase:
            raise av.VaultError("Incorrect passphrase.", exit_code=2)
        self.compacted.append(bundle.resolve())


def make_passphrase_fd(secret: bytes) -> int:
    r_fd, w_fd = os.pipe()
    os.write(w_fd, secret)
    os.close(w_fd)
    return r_fd


class ValidationTests(unittest.TestCase):
    def test_valid_vault_names(self) -> None:
        for name in ("default", "work", "hermes_1", "ai-2.0"):
            self.assertEqual(av.validate_vault_name(name), name)

    def test_invalid_vault_names(self) -> None:
        for bad in ("", "..", "../evil", "-dash", ".hidden", "has space", "a/b", "a" * 65):
            with self.assertRaises(av.VaultError):
                av.validate_vault_name(bad)

    def test_passphrase_validation(self) -> None:
        self.assertEqual(av.validate_passphrase("correct-horse-battery", for_create=True), b"correct-horse-battery")
        with self.assertRaises(av.VaultError):
            av.validate_passphrase("", for_create=False)
        with self.assertRaises(av.VaultError):
            av.validate_passphrase("short", for_create=True)
        with self.assertRaises(av.VaultError):
            av.validate_passphrase("bad\npassphrase", for_create=True)
        with self.assertRaises(av.VaultError):
            av.validate_passphrase("bad\x00passphrase", for_create=True)

    def test_cloud_path_rejected(self) -> None:
        cloud = Path("/Users/someone/Library/Mobile Documents/com~apple~CloudDocs/vault")
        with self.assertRaises(av.VaultError):
            av.VaultStore(cloud)
        # Override works
        store = av.VaultStore(cloud, allow_cloud=True)
        self.assertEqual(store.home, cloud)


class LifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="av-unit-"))
        self.store = av.VaultStore(self.tmp / "vault-home")
        self.backend = FakeBackend()

    def tearDown(self) -> None:
        # Ensure mnt/ is writable before rmtree
        mnt = self.tmp / "vault-home" / "mnt"
        if mnt.exists():
            os.chmod(mnt, 0o700)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_create_open_close_and_anti_spillover(self) -> None:
        fd = make_passphrase_fd(b"super-secret-passphrase\n")
        try:
            rc = av.cmd_create(
                self.store,
                self.backend,
                name="default",
                size="10g",
                leave_open=False,
                allow_timemachine=True,
                passphrase_fd=fd,
                quiet=True,
            )
            self.assertEqual(rc, 0)
        finally:
            os.close(fd)

        # Vault exists, is closed, mountpoint removed, mnt/ is 0500
        self.assertTrue(self.store.bundle_path("default").exists())
        self.assertFalse(self.store.mount_path("default").exists())
        self.assertEqual(stat.S_IMODE(self.store.mnt_dir.lstat().st_mode), 0o500)

        # Plaintext spillover protection: creating a dir inside mnt/ fails with EACCES
        with self.assertRaises(PermissionError):
            (self.store.mnt_dir / "default").mkdir()

        # Open with wrong passphrase fails and cleans up mountpoint
        bad_fd = make_passphrase_fd(b"wrong-passphrase\n")
        try:
            with self.assertRaises(av.VaultError) as ctx:
                av.cmd_open(
                    self.store,
                    self.backend,
                    name="default",
                    read_only=False,
                    passphrase_fd=bad_fd,
                    quiet=True,
                )
            self.assertEqual(ctx.exception.exit_code, 2)
        finally:
            os.close(bad_fd)
        self.assertFalse(self.store.mount_path("default").exists())
        self.assertEqual(stat.S_IMODE(self.store.mnt_dir.lstat().st_mode), 0o500)

        # Open with correct passphrase succeeds and hardens mounted dir
        good_fd = make_passphrase_fd(b"super-secret-passphrase")
        try:
            rc = av.cmd_open(
                self.store,
                self.backend,
                name="default",
                read_only=False,
                passphrase_fd=good_fd,
                quiet=True,
            )
            self.assertEqual(rc, 0)
        finally:
            os.close(good_fd)

        mnt = self.store.mount_path("default")
        self.assertTrue(mnt.exists())
        self.assertTrue((mnt / ".metadata_never_index").exists())
        self.assertTrue((mnt / ".fseventsd" / "no_log").exists())
        self.assertEqual(stat.S_IMODE(mnt.lstat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.store.mnt_dir.lstat().st_mode), 0o500)

        # Idempotent open does not prompt again
        rc = av.cmd_open(
            self.store,
            self.backend,
            name="default",
            read_only=False,
            passphrase_fd=None,
            quiet=True,
        )
        self.assertEqual(rc, 0)

        # Clean out fake mounted contents (in real APFS, unmount disappears them)
        shutil.rmtree(mnt / ".fseventsd")
        (mnt / ".metadata_never_index").unlink()

        # Close + compact
        compact_fd = make_passphrase_fd(b"super-secret-passphrase")
        try:
            rc = av.cmd_close(
                self.store,
                self.backend,
                name="default",
                close_all=False,
                force=False,
                compact=True,
                passphrase_fd=compact_fd,
                quiet=True,
            )
            self.assertEqual(rc, 0)
        finally:
            os.close(compact_fd)
        self.assertFalse(mnt.exists())
        self.assertEqual(stat.S_IMODE(self.store.mnt_dir.lstat().st_mode), 0o500)
        self.assertEqual(len(self.backend.compacted), 1)

        # Idempotent close
        rc = av.cmd_close(
            self.store,
            self.backend,
            name="default",
            close_all=False,
            force=False,
            compact=False,
            passphrase_fd=None,
            quiet=True,
        )
        self.assertEqual(rc, 0)

    def test_create_rolls_back_on_failure(self) -> None:
        self.backend.fail_attach_after_create = True
        fd = make_passphrase_fd(b"super-secret-passphrase")
        try:
            with self.assertRaises(av.VaultError):
                av.cmd_create(
                    self.store,
                    self.backend,
                    name="broken",
                    size="10g",
                    leave_open=False,
                    allow_timemachine=True,
                    passphrase_fd=fd,
                    quiet=True,
                )
        finally:
            os.close(fd)
        self.assertFalse(self.store.bundle_path("broken").exists())
        self.assertFalse(self.store.mount_path("broken").exists())

    def test_refuses_non_empty_mountpoint(self) -> None:
        self.store.ensure_layout()
        with self.store.writable_mnt_parent():
            mnt = self.store.mount_path("default")
            mnt.mkdir(mode=0o700)
            (mnt / "accidental.txt").write_text("plaintext", encoding="utf-8")
        with self.assertRaises(av.VaultError):
            self.store.prepare_mountpoint("default")

    def test_plist_parsing(self) -> None:
        sample = plistlib.dumps(
            {
                "images": [
                    {
                        "image-path": "/tmp/example.sparsebundle",
                        "system-entities": [
                            {"dev-entry": "/dev/disk7"},
                            {"dev-entry": "/dev/disk7s1", "mount-point": "/tmp/mnt/example"},
                        ],
                    }
                ]
            }
        )
        backend = av.DiskImageBackend()
        fake_res = subprocess.CompletedProcess(args=[], returncode=0, stdout=sample, stderr=b"")
        with mock.patch.object(backend, "_run", return_value=fake_res):
            items = backend.list_attached()
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].dev_entry, "/dev/disk7")
        self.assertEqual(items[0].mount_point, Path("/tmp/mnt/example").resolve(strict=False))


@unittest.skipUnless(
    os.environ.get("AGENT_VAULT_LIVE_TEST") == "1" and sys.platform == "darwin",
    "Set AGENT_VAULT_LIVE_TEST=1 on macOS to run real diskutil/hdiutil integration test",
)
class LiveMacOSIntegrationTest(unittest.TestCase):
    def test_real_create_open_write_close_cycle(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="av-live-"))
        home = tmp / "home"
        pw = b"live-test-passphrase-2026\n"
        try:
            # 1. Create
            fd = make_passphrase_fd(pw)
            r = subprocess.run(
                [
                    sys.executable,
                    str(TOOL_PATH),
                    "--home",
                    str(home),
                    "create",
                    "testvault",
                    "--size",
                    "64m",
                    "--passphrase-fd",
                    str(fd),
                ],
                pass_fds=(fd,),
                capture_output=True,
                text=True,
            )
            os.close(fd)
            self.assertEqual(r.returncode, 0, f"create failed: {r.stdout}\n{r.stderr}")
            self.assertTrue((home / "vaults" / "testvault.sparsebundle").exists())
            self.assertFalse((home / "mnt" / "testvault").exists())

            # 2. Open
            fd = make_passphrase_fd(pw)
            r = subprocess.run(
                [
                    sys.executable,
                    str(TOOL_PATH),
                    "--home",
                    str(home),
                    "open",
                    "testvault",
                    "-q",
                    "--passphrase-fd",
                    str(fd),
                ],
                pass_fds=(fd,),
                capture_output=True,
                text=True,
            )
            os.close(fd)
            self.assertEqual(r.returncode, 0, f"open failed: {r.stdout}\n{r.stderr}")
            mnt = Path(r.stdout.strip())
            self.assertTrue(mnt.is_dir())
            self.assertTrue((mnt / ".metadata_never_index").exists())
            self.assertEqual(stat.S_IMODE(mnt.lstat().st_mode), 0o700)

            # Write a secret file inside the mounted encrypted volume
            secret_file = mnt / "memory.md"
            secret_file.write_text("top-secret-agent-memory", encoding="utf-8")
            self.assertEqual(secret_file.read_text(encoding="utf-8"), "top-secret-agent-memory")

            # 3. Status shows OPEN
            r = subprocess.run(
                [sys.executable, str(TOOL_PATH), "--home", str(home), "status", "testvault"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(r.returncode, 0)
            self.assertIn("OPEN", r.stdout)

            # 4. Close
            r = subprocess.run(
                [sys.executable, str(TOOL_PATH), "--home", str(home), "close", "testvault"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(r.returncode, 0, f"close failed: {r.stdout}\n{r.stderr}")
            self.assertFalse(mnt.exists())

            # 5. Re-open and verify persisted data survived encryption/decryption
            fd = make_passphrase_fd(pw)
            r = subprocess.run(
                [
                    sys.executable,
                    str(TOOL_PATH),
                    "--home",
                    str(home),
                    "open",
                    "testvault",
                    "-q",
                    "--passphrase-fd",
                    str(fd),
                ],
                pass_fds=(fd,),
                capture_output=True,
                text=True,
            )
            os.close(fd)
            self.assertEqual(r.returncode, 0, f"re-open failed: {r.stdout}\n{r.stderr}")
            self.assertEqual((mnt / "memory.md").read_text(encoding="utf-8"), "top-secret-agent-memory")

            # 6. Final close + compact
            fd = make_passphrase_fd(pw)
            r = subprocess.run(
                [
                    sys.executable,
                    str(TOOL_PATH),
                    "--home",
                    str(home),
                    "close",
                    "testvault",
                    "--compact",
                    "--passphrase-fd",
                    str(fd),
                ],
                pass_fds=(fd,),
                capture_output=True,
                text=True,
            )
            os.close(fd)
            self.assertEqual(r.returncode, 0, f"final close failed: {r.stdout}\n{r.stderr}")
        finally:
            # Best-effort detach if test failed mid-way
            subprocess.run(
                [sys.executable, str(TOOL_PATH), "--home", str(home), "close", "--all", "--force"],
                capture_output=True,
            )
            if (home / "mnt").exists():
                os.chmod(home / "mnt", 0o700)
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
