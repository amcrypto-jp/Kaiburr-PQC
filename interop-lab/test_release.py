# SPDX-License-Identifier: Apache-2.0
"""Release input checks, independent of Docker and the OpenSSL toolchain."""
import hashlib
import io
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import tarfile
import tempfile
import unittest

lab = runpy.run_path(str(Path(__file__).with_name("lab")))
RELEASE = lab["RELEASE"]
MODULE = "lib/ossl-modules/kaiburr.so"
DOCS = "share/doc/kaiburr_provider"


class ReleaseVerification(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def test_archive_and_embedded_module(self):
        module = b"fixture provider"
        expected = hashlib.sha256(module).hexdigest()
        sbom = {"metadata": {"component": {"name": "kaiburr-openssl-provider", "version": "1.0.0",
                 "properties": [{"name": "kaiburr:sourceCommit", "value": "a" * 40}]}},
                "components": [{"bom-ref": "file:" + MODULE, "hashes": [{"alg": "SHA-256", "content": expected}]}]}
        archive = self.root / (RELEASE + ".tar.gz")
        for data in [module, b"different module"]:
            with tarfile.open(archive, "w:gz") as tar:
                for name, value in [(MODULE, data), (DOCS + "/examples/openssl.cnf", b"config"),
                                    (DOCS + "/sbom.json", json.dumps(sbom).encode())]:
                    member = tarfile.TarInfo(f"{RELEASE}/{name}")
                    member.size = len(value)
                    tar.addfile(member, io.BytesIO(value))
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            if data == module:
                files, provenance = lab["verified_files"](archive, digest)
                self.assertEqual(files["kaiburr.so"], module)
                self.assertEqual(provenance["module_sha256"], expected)
                self.assertEqual(provenance["source_commit"], "a" * 40)
                with self.assertRaisesRegex(ValueError, "trusted SHA-256"):
                    lab["verified_files"](archive, "0" * 64)
            else:
                with self.assertRaisesRegex(ValueError, "release SBOM"):
                    lab["verified_files"](archive, digest)

    @unittest.skipUnless(shutil.which("gpg") and shutil.which("gpgv"), "needs GnuPG")
    def test_signed_manifest(self):
        home = self.root / "gnupg"
        home.mkdir(mode=0o700)
        keyring = self.root / "fixture.gpg"
        command = ["gpg", "--homedir", str(home), "--batch", "--yes", "--pinentry-mode", "loopback",
                   "--passphrase", ""]
        def gpg(*args):
            return subprocess.run([*command, *args], check=True, capture_output=True).stdout
        listing = gpg("--with-colons", "--show-keys", str(lab["RELEASE_KEYRING"])).decode().splitlines()
        primary = [listing[i + 1].split(":")[9] for i, line in enumerate(listing) if line.startswith("pub:")]
        self.assertEqual(primary, ["B55805C81C8785E6A458ABC4D6AC14B0469F1B57"])
        gpg("--quick-generate-key", "Kaiburr test <fixture@example.invalid>", "ed25519", "sign", "1d")
        keyring.write_bytes(gpg("--export", "fixture@example.invalid"))
        manifest = self.root / "SHA256SUMS"
        signature = self.root / "SHA256SUMS.asc"
        row = "e" * 64 + "  " + RELEASE + ".tar.gz\n"
        manifest.write_text(row)
        gpg("--armor", "--detach-sign", "--output", str(signature), str(manifest))
        self.assertEqual(lab["signed_digest"](self.root, keyring), "e" * 64)
        with self.assertRaisesRegex(ValueError, "signature"):
            lab["signed_digest"](self.root, lab["RELEASE_KEYRING"])
        manifest.write_text(row * 2)
        with self.assertRaisesRegex(ValueError, "signature"):
            lab["signed_digest"](self.root, keyring)
        gpg("--armor", "--detach-sign", "--output", str(signature), str(manifest))
        with self.assertRaisesRegex(ValueError, "one provider archive digest"):
            lab["signed_digest"](self.root, keyring)


if __name__ == "__main__":
    unittest.main()
