import hashlib
import os
import pathlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile

RETICULUM = pathlib.Path(__file__).resolve().parents[1] / "reticulum"


def build_wheel(directory, name, code, requires=(), command=None):
    module = name.replace("-", "_")
    info = f"{module}-1.0.dist-info"
    files = {
        f"{module}.py": code,
        f"{info}/METADATA": f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n"
        + "".join(f"Requires-Dist: {requirement}\n" for requirement in requires),
        f"{info}/WHEEL": "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
    }
    if command:
        files[f"{info}/entry_points.txt"] = f"[console_scripts]\n{command} = {module}:main\n"
    files[f"{info}/RECORD"] = "".join(f"{path},,\n" for path in [*files, f"{info}/RECORD"])
    path = directory / f"{module}-1.0-py3-none-any.whl"
    with zipfile.ZipFile(path, "w") as archive:
        for member, text in files.items():
            archive.writestr(member, text)
    return path


def as_source_only(wheel):
    """Replaces a wheel with a source archive whose build hands the same wheel back."""
    stem = wheel.name.removesuffix("-py3-none-any.whl")
    files = {
        "pyproject.toml": '[build-system]\nrequires = []\nbuild-backend = "backend"\n'
        'backend-path = ["."]\n',
        "backend.py": "import shutil\ndef build_wheel(directory, *args):\n"
        f"    shutil.copy({wheel.name!r}, directory)\n    return {wheel.name!r}\n",
        "PKG-INFO": f"Metadata-Version: 2.1\nName: {stem.split('-')[0]}\nVersion: 1.0\n",
    }
    path = wheel.with_name(f"{stem}.tar.gz")
    with tarfile.open(path, "w:gz") as archive:
        for member, text in files.items():
            source = wheel.with_name(member)
            source.write_text(text)
            archive.add(source, f"{stem}/{member}")
            source.unlink()
        archive.add(wheel, f"{stem}/{wheel.name}")
    wheel.unlink()
    return path


class Install(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = pathlib.Path(temp.name).resolve()
        self.source, self.target = root / "source", root / "target"
        self.index = self.source / "index"
        self.index.mkdir(parents=True)
        shutil.copy(RETICULUM / "install.sh", self.source)
        self.core = build_wheel(self.index, "radio-core", "VERSION = 'as recorded'\n")
        self.daemon = build_wheel(
            self.index,
            "radio-daemon",
            "import radio_core\ndef main():\n    print(radio_core.VERSION)\n",
            requires=["radio-core"],
            command="rnsd",
        )
        self.record(self.core, self.daemon)

    def record(self, *files, hashes=True):
        lines = ["--no-index", "--find-links index"]
        for file in files:
            name = file.name.split("-")[0].replace("_", "-")
            digest = hashlib.sha256(file.read_bytes()).hexdigest()
            lines.append(f"{name}==1.0" + (f" --hash=sha256:{digest}" if hashes else ""))
        (self.source / "requirements.txt").write_text("\n".join(lines) + "\n")

    def install(self, **env):
        return subprocess.run(
            ["bash", str(self.source / "install.sh"), str(self.target)],
            env={**os.environ, "PYTHON": sys.executable, **env},
            umask=0o077,
            capture_output=True,
            text=True,
        )

    def assert_installed(self, **env):
        run = self.install(**env)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        return run

    def assert_refused(self, says):
        run = self.install()
        self.assertNotEqual(run.returncode, 0, run.stdout)
        self.assertIn(says, run.stdout + run.stderr)

    def rnsd(self):
        return subprocess.run(
            [str(self.target / "bin" / "rnsd")], capture_output=True, text=True, check=True
        ).stdout.strip()

    def environments(self):
        return [path for path in self.target.glob("venv.*") if path.is_dir()]

    def test_installs_the_list_and_prints_where_things_are(self):
        run = self.assert_installed()
        self.assertEqual(self.rnsd(), "as recorded")
        self.assertIn(f'rnsd_path = "{self.target}/venv/bin/rnsd"', run.stdout)
        self.assertIn(f'adapter_python = "{self.target}/venv/bin/python"', run.stdout)
        imported = subprocess.run(
            [str(self.target / "venv" / "bin" / "python"), "-I", "-c", "import radio_core"]
        )
        self.assertEqual(imported.returncode, 0)
        # A station running as another user has to be able to execute rnsd.
        closed = [
            path
            for path in [self.target, *self.target.rglob("*")]
            if not path.is_symlink() and not path.stat().st_mode & 0o004
        ]
        self.assertEqual(closed, [])

    def test_runs_again_and_keeps_one_environment(self):
        self.assert_installed()
        self.assert_installed()
        self.assertEqual(self.rnsd(), "as recorded")
        self.assertEqual(len(self.environments()), 1)

    def test_refuses_a_package_swapped_on_the_index(self):
        build_wheel(self.index, "radio-core", "VERSION = 'swapped'\n")
        self.assert_refused("DO NOT MATCH THE HASHES")
        self.assertFalse((self.target / "venv").exists())
        self.assertEqual(self.environments(), [])

    def test_refuses_a_dependency_missing_from_the_list(self):
        self.record(self.daemon)
        self.assert_refused("requires radio-core, which is not installed")
        self.assertFalse((self.target / "venv").exists())
        self.assertEqual(self.environments(), [])

    def test_refuses_a_list_without_hashes(self):
        self.record(self.core, self.daemon, hashes=False)
        self.assert_refused("Hashes are required")

    def test_refuses_to_build_a_package_from_source(self):
        self.record(as_source_only(self.core), self.daemon)
        self.assert_refused("Could not find a version that satisfies the requirement radio-core")

    def test_ignores_the_operators_pip_settings(self):
        elsewhere = self.target.parent / "elsewhere"
        config = self.target.parent / "pip.conf"
        config.write_text(f"[install]\ntarget = {elsewhere}\n")
        self.assert_installed(PIP_CONFIG_FILE=str(config), PIP_TARGET=str(elsewhere))
        self.assertEqual(self.rnsd(), "as recorded")
        self.assertFalse(elsewhere.exists())

    def test_a_refused_run_leaves_the_previous_install_working(self):
        self.assert_installed()
        build_wheel(self.index, "radio-core", "VERSION = 'swapped'\n")
        self.assert_refused("DO NOT MATCH THE HASHES")
        self.assertEqual(self.rnsd(), "as recorded")
        self.assertEqual(len(self.environments()), 1)


if __name__ == "__main__":
    unittest.main()
