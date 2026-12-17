"""Fetch the Linux tool archives pinned in nixpkgs androidenv/repo.json."""

import hashlib
from pathlib import Path
import subprocess
import zipfile

archives = {
    "build-tools_r35_linux": "2cfaa0bbb2336e9ec18ed3ecea84fa2e2af607bc",
    "platform-35_r02": "0bb560a90a7a2cbd0dd8348224d518b638fe7949",
    "android-ndk-r27c-linux": "090e8083a715fdb1a3e402d0763c388abb03fb4e",
}
root = Path(__file__).resolve().parent / ".tools"
root.mkdir(exist_ok=True)
for name, digest in archives.items():
    path = root / (name + ".zip")
    complete = root / name / ".complete"
    if complete.exists():
        continue
    if not path.exists():
        subprocess.run(
            [
                "curl",
                "-fSL",
                "--retry",
                "2",
                "-o",
                path,
                "https://dl.google.com/android/repository/" + path.name,
            ],
            check=True,
        )
    with path.open("rb") as f:
        if hashlib.file_digest(f, "sha1").hexdigest() != digest:
            raise SystemExit("Checksum mismatch for " + name)
    with zipfile.ZipFile(path) as archive:
        for entry in archive.infolist():
            if name.startswith("platform") and not entry.filename.endswith(
                "/android.jar"
            ):
                continue
            existing = root / name / entry.filename
            if existing.is_symlink():
                existing.unlink()
            dest = Path(archive.extract(entry, root / name))
            mode = entry.external_attr >> 16
            if mode & 0o170000 == 0o120000:
                target = dest.read_text()
                dest.unlink()
                dest.symlink_to(target)
            elif mode & 0o111:
                dest.chmod(0o755)
    complete.touch()
