"""Build a wheel in a scratch directory and exercise it outside the checkout."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import venv


def check_installed() -> None:
    # This runs under the fresh interpreter with isolated import paths.
    from importlib.metadata import distribution

    import dualgate
    from dualgate.orchestrator import SCHEMA_PATH, STRUCTURED_SCHEMA_PATH

    dist = distribution("dualgate")
    if not Path(dualgate.__file__).resolve().is_relative_to(Path(sys.prefix).resolve()):
        raise RuntimeError("DualGate was imported from outside the test environment")
    if dist.requires or dist.version != dualgate.__version__:
        raise RuntimeError("Unexpected dependencies or inconsistent version metadata")
    if dist.metadata.get("License-Expression") != "MIT":
        raise RuntimeError("Missing MIT license expression")
    licenses = [f for f in dist.files or () if f.name == "LICENSE" and f.parent.name == "licenses"]
    if len(licenses) != 1 or not licenses[0].read_text(encoding="utf-8").startswith("MIT License"):
        raise RuntimeError("Expected the MIT license in the wheel")
    if "reviewed_files" not in json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))["required"]:
        raise RuntimeError("Missing or invalid review schema")
    if "p1_resolutions" not in json.loads(STRUCTURED_SCHEMA_PATH.read_text(encoding="utf-8"))["required"]:
        raise RuntimeError("Missing or invalid structured review schema")
    print(dist.version)


def check_wheel(*, offline: bool) -> None:
    root = Path(__file__).resolve().parents[1]
    env = os.environ.copy()
    for key in ("PYTHONPATH", "PYTHONHOME", "PYTHONUSERBASE"):
        env.pop(key, None)
    env.update(PYTHONNOUSERSITE="1", PYTHONDONTWRITEBYTECODE="1", PIP_DISABLE_PIP_VERSION_CHECK="1")
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp).resolve()
        source, wheels, target = base / "source", base / "wheels", base / "venv"
        source.mkdir()
        for name in ("LICENSE", "README.md", "pyproject.toml"):
            shutil.copy2(root / name, source)
        shutil.copytree(root / "src" / "dualgate", source / "src" / "dualgate",
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        flags = ["--no-build-isolation", "--no-index"] if offline else []
        # pip nests its temporary wheel cache several levels deep. Give just the
        # build process an extended Windows path, keeping venv launchers portable.
        build_env = env.copy()
        if os.name == "nt" and len(str(base.parent)) > 100 and not str(base).startswith("\\\\"):
            build_env["TMPDIR"] = "\\\\?\\" + str(base.parent)
        subprocess.run([sys.executable, "-m", "pip", "wheel", "--no-deps", *flags, "-w", str(wheels), "."],
                       cwd=source, env=build_env, check=True)
        wheel, = wheels.glob("dualgate-*.whl")
        venv.create(target, with_pip=True)
        scripts = target / ("Scripts" if os.name == "nt" else "bin")
        python = str(scripts / ("python.exe" if os.name == "nt" else "python"))
        cli = str(scripts / ("dualgate.exe" if os.name == "nt" else "dualgate"))
        work = base / "consumer"
        work.mkdir()
        subprocess.run([python, "-I", "-m", "pip", "install", "--no-index", "--no-deps", str(wheel)],
                       cwd=work, env=env, check=True)

        def run(*args: str) -> str:
            return subprocess.check_output(args, cwd=work, env=env, encoding="utf-8").strip()

        version = run(python, "-I", "-B", str(Path(__file__).resolve()), "--installed")
        for entry in ((cli,), (python, "-I", "-B", "-m", "dualgate")):
            if run(*entry, "--version") != f"dualgate {version}" or "plan-review" not in run(*entry, "--help"):
                raise RuntimeError("Entry point failed the version or help check")
            for lang, heading in (("en", "Goal"), ("zh", "目标"), ("ja", "目的")):
                draft = run(*entry, "scaffold-plan", "--lang", lang)
                if not draft.startswith(f"## 1. {heading}\n") or draft.count("[[dualgate:") != 9:
                    raise RuntimeError(f"Unexpected {lang} plan template")
        if list(work.iterdir()):
            raise RuntimeError("Read-only CLI commands created workspace state")
        print(f"Verified installed DualGate {version}, entry points, three templates, license and review schema")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true", help="Use the current build backend without downloading packages")
    parser.add_argument("--installed", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.installed:
        check_installed()
    else:
        check_wheel(offline=args.offline)
