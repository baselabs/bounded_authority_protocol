"""Apply the staged-blob publish guard to the tracked working tree."""

import os
import subprocess
from pathlib import Path


def main():
    checker = Path(__file__).with_name("check_sdk_publish_infra.sh").resolve()
    paths = subprocess.check_output(["git", "ls-files", "-z"]).split(b"\0")
    failed = False
    for raw_path in filter(None, paths):
        path = Path(os.fsdecode(raw_path))
        if not path.is_file() and not path.is_symlink():
            continue  # Deleted paths have no candidate content.
        result = subprocess.run([checker, str(path)], input=path.read_bytes(), check=False)
        failed = failed or result.returncode != 0
    if failed:
        raise SystemExit("SDK publish infrastructure is forbidden. See sdks/README.md.")
    print("No SDK publish infrastructure found.")


if __name__ == "__main__":
    main()
