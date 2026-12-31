"""Run production module unit tests in a small generated crate.

Sources and tests are copied unchanged. Central constants and dependency versions
come from the repository. Full-crate tests verify integration and daemon output.
Generated sources and artifacts stay under target/.
"""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tomllib


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in {"encoding", "json"}:
        raise SystemExit("usage: python3 performance/check_module.py encoding|json")
    mode = sys.argv[1]
    root = Path(__file__).resolve().parents[1]
    work = root / "target" / "resource_loop_checks"
    source = work / "src"
    source.mkdir(parents=True, exist_ok=True)
    packages = tomllib.loads((root / "Cargo.lock").read_text())["package"]
    package = tomllib.loads((root / "Cargo.toml").read_text())["package"]
    direct = next(p for p in packages if p["name"] == package["name"] and p["version"] == package["version"])["dependencies"]
    versions = {}
    for name in ["base64", "urlencoding", "serde_json", "serde"]:
        entry = next(dep.split() for dep in direct if dep.split()[0] == name)
        versions[name] = entry[1] if len(entry) > 1 else next(p["version"] for p in packages if p["name"] == name)
    manifest = ('[package]\nname="resource_loop_checks"\nversion="0.0.0"\nedition="2024"\n'
                '[dependencies]\n' + ''.join(f'{name}="={versions[name]}"\n' for name in ["base64", "urlencoding", "serde_json"])
                + f'serde={{version="={versions["serde"]}",features=["derive"]}}\n'
                '[profile.test]\ndebug=0\n')
    (work / "Cargo.toml").write_text(manifest)
    if mode == "encoding":
        original = root / "src" / "encoding"
        shutil.copytree(original, source / "encoding", dirs_exist_ok=True)
        module = (original / "mod.rs").read_text().replace("pub mod pre_encoding;", "")
        (source / "encoding" / "mod.rs").write_text(module)
        args = (root / "src" / "cmd" / "scan" / "args.rs").read_text()
        encoders = re.search(r"pub const ENCODER_VALUES:.*?=\s*&\[.*?\];", args, re.S).group()
        body = 'mod encoding;\nmod cmd { pub mod scan {\n' + encoders + '\n}}\n'
    else:
        (source / "utils").mkdir(exist_ok=True)
        shutil.copy2(root / "src" / "utils" / "json.rs", source / "utils" / "json.rs")
        constants = (root / "src" / "parameter_analysis" / "mod.rs").read_text()
        cap = re.search(r"pub(?:\(crate\))? const MAX_DISCOVERED_PARAMS:.*?;", constants, re.S).group()
        body = ('mod utils { pub mod json; }\nmod parameter_analysis {\n' + cap + '\n}\n'
                '#[macro_export] macro_rules! dbg_log { ($($arg:tt)*) => {{ let _ = format_args!($($arg)*); }}; }\n')
    (source / "lib.rs").write_text('#![allow(dead_code)]\n' + body)
    subprocess.run(["cargo", "test", "--offline", "--manifest-path", str(work / "Cargo.toml"),
                    "--target-dir", str(root / "target"), "--lib", "--quiet"],
                   check=True, cwd=root, env=os.environ)


if __name__ == "__main__":
    main()
