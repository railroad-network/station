import hashlib
import os
import pathlib
import shutil
import subprocess
import sys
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

    def record(self, *wheels):
        lines = ["--no-index", "--find-links index"]
        for wheel in wheels:
            name = wheel.name.split("-")[0].replace("_", "-")
            digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
            lines.append(f"{name}==1.0 --hash=sha256:{digest}")
        (self.source / "requirements.txt").write_text("\n".join(lines) + "\n")

    def install(self):
        return subprocess.run(
            ["bash", str(self.source / "install.sh"), str(self.target)],
            env={**os.environ, "PYTHON": sys.executable},
            capture_output=True,
            text=True,
        )

    def assert_installed(self):
        run = self.install()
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

    def test_a_refused_run_leaves_the_previous_install_working(self):
        self.assert_installed()
        build_wheel(self.index, "radio-core", "VERSION = 'swapped'\n")
        self.assert_refused("DO NOT MATCH THE HASHES")
        self.assertEqual(self.rnsd(), "as recorded")
        self.assertEqual(len(self.environments()), 1)


if __name__ == "__main__":
    unittest.main()
