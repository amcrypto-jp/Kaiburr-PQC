#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Recover a backup and rotate a SOPS deployment secret using disposable identities."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tarfile
import tempfile


def run(args, cwd, *, data=b"", environment=None, expect_success=True):
    env = {k: v for k, v in os.environ.items() if not k.startswith("SOPS_")}
    env.update(XDG_CONFIG_HOME=str(cwd / "config"), SOPS_DISABLE_VERSION_CHECK="1")
    env.update(environment or {})
    result = subprocess.run(args, cwd=cwd, input=data, capture_output=True, env=env, timeout=60)
    if (result.returncode == 0) != expect_success:
        raise RuntimeError(f"{Path(args[0]).name} returned {result.returncode}: " +
                           result.stderr.decode(errors="replace")[-800:])
    if not expect_success and result.stdout:
        raise RuntimeError("unexpected plaintext after decryption failure")
    return result.stdout


def generate(cwd, name):
    identity = cwd / (name + ".key")
    public = run(["age-plugin-kaiburr", "keygen", "-o", identity], cwd)
    if run(["age-plugin-kaiburr", "recipient", identity], cwd) != public:
        raise ValueError("public-key recovery mismatch")
    if os.name == "posix" and stat.S_IMODE(identity.stat().st_mode) & 0o077:
        raise ValueError("identity permissions allow group or other access")
    return identity, public.decode("ascii").strip()


def archive():
    stream = io.BytesIO()
    contents = hashlib.shake_256(b"Kaiburr offline backup demonstration").digest(1024 * 1024)
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        info = tarfile.TarInfo("recovery/data.bin")
        info.size = len(contents)
        info.mode = 0o600
        tar.addfile(info, io.BytesIO(contents))
    return stream.getvalue()


def recover(work, sender, identity, public, image):
    recovery = work / "recovery"
    recovery.mkdir(mode=0o700)
    (sender / "recipients.txt").write_text(public + "\n")
    original = archive()
    encrypted = run(["age", "-R", "recipients.txt"], sender, data=original)
    (recovery / "backup.tar.age").write_bytes(encrypted)
    shutil.copy2(identity, recovery / "saved.key")
    if image:
        tools = {}
        for name in ("age", "age-plugin-kaiburr"):
            binary = shutil.which(name)
            if binary is None:
                raise FileNotFoundError(name)
            tools[name] = Path(binary).resolve()
        args = ["docker", "run", "--rm", "--pull=never", "--network", "none", "--read-only",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--user", f"{os.getuid()}:{os.getgid()}", "--tmpfs", "/tmp",
                "--mount", f"type=bind,src={recovery},dst=/restore,readonly"]
        for name, binary in tools.items():
            args.extend(["--mount", f"type=bind,src={binary},dst=/usr/local/bin/{name},readonly"])
        args.extend([image, "/usr/local/bin/age", "-d", "-i", "/restore/saved.key",
                     "/restore/backup.tar.age"])
    else:
        args = ["age", "-d", "-i", "saved.key", "backup.tar.age"]
    result = run(args, recovery)
    digest = hashlib.sha256(original).hexdigest()
    if hashlib.sha256(result).hexdigest() != digest:
        raise ValueError("restored archive digest mismatch")
    print(f"Restored {len(result):,} archive bytes. SHA-256 {digest}", flush=True)


def rotate(work, old_key, old_pub, new_key, new_pub):
    repo = work / "deployment"
    repo.mkdir()
    source = repo / "deployment.yaml"
    ciphertext = repo / "deployment.enc.yaml"
    data = {"database_password": "disposable-example", "replicas": 3}
    policy = repo / ".sops.yaml"
    def policy_for(recipient):
        policy.write_text("creation_rules:\n  - path_regex: 'deployment.*[.]yaml$'\n    age: " +
                          recipient + "\n")
    def decrypt(key, success=True):
        return run(["sops", "decrypt", "--output-type", "json", ciphertext.name], repo,
                   environment={"SOPS_AGE_KEY_FILE": str(key)}, expect_success=success)
    source.write_text("database_password: disposable-example\nreplicas: 3\n")
    policy_for(old_pub)
    original = run(["sops", "encrypt", source.name], repo)
    ciphertext.write_bytes(original)
    if json.loads(decrypt(old_key)) != data or data["database_password"].encode() in original:
        raise ValueError("unexpected initial SOPS contents")
    decrypt(new_key, False)
    policy_for(new_pub)
    run(["sops", "rotate", "--in-place", "--add-age", new_pub, "--rm-age", old_pub,
         ciphertext.name], repo, environment={"SOPS_AGE_KEY_FILE": str(old_key)})
    updated = ciphertext.read_bytes()
    if (json.loads(decrypt(new_key)) != data or old_pub.encode() in updated
            or new_pub.encode() not in updated or original == updated):
        raise ValueError("SOPS rotation did not replace the recipient and recover the secret")
    decrypt(old_key, False)
    print("SOPS rotated the data key and recipient. Only the replacement identity opened the new revision.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--recovery-image", help="recover inside an offline Docker image already present locally")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="kaiburr-workflows-") as tmp:
        work = Path(tmp)
        sender = work / "sender"
        sender.mkdir(mode=0o700)
        old_key, old_pub = generate(sender, "old")
        new_key, new_pub = generate(sender, "new")
        recover(work, sender, old_key, old_pub, args.recovery_image)
        rotate(work, old_key, old_pub, new_key, new_pub)


if __name__ == "__main__":
    main()
