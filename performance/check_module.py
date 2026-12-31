"""Run unchanged encoding unit tests against copied production sources.

This small harness avoids relinking the scanner's thousands of unrelated
tests on every encoding round. Full-crate tests still verify integration.
Generated sources and Cargo artifacts stay under target/.
"""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tomllib


def main():
    if sys.argv[1:] != ["encoding"]:
        raise SystemExit("usage: python3 performance/check_module.py encoding")
    root = Path(__file__).resolve().parents[1]
    work = root / "target" / "resource_loop_checks"
    source = work / "src"
    source.mkdir(parents=True, exist_ok=True)
    versions = {p["name"]: p["version"] for p in tomllib.loads((root / "Cargo.lock").read_text())["package"]}
    manifest = ('[package]\nname="resource_loop_checks"\nversion="0.0.0"\nedition="2024"\n'
                '[dependencies]\n' + ''.join(f'{name}="={versions[name]}"\n' for name in ["base64", "urlencoding", "serde_json"])
                + f'serde={{version="={versions["serde"]}",features=["derive"]}}\n'
                '[profile.test]\ndebug=0\n')
    (work / "Cargo.toml").write_text(manifest)
    original = root / "src" / "encoding"
    shutil.copytree(original, source / "encoding", dirs_exist_ok=True)
    module = (root / "src" / "encoding" / "mod.rs").read_text().replace("pub mod pre_encoding;", "")
    (source / "encoding" / "mod.rs").write_text(module)
    args = (root / "src" / "cmd" / "scan" / "args.rs").read_text()
    encoders = re.search(r"pub const ENCODER_VALUES:.*?=\s*&\[.*?\];", args, re.S).group()
    (source / "lib.rs").write_text('#![allow(dead_code)]\nmod encoding;\nmod cmd { pub mod scan {\n' + encoders + '\n}}\n')
    subprocess.run(["cargo", "test", "--offline", "--manifest-path", str(work / "Cargo.toml"),
                    "--target-dir", str(root / "target"), "--lib", "--quiet"],
                   check=True, cwd=root, env=os.environ)


if __name__ == "__main__":
    main()
