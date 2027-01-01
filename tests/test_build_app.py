"""Unit tests for setup/build_app.py. No containers or network."""
import contextlib
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "setup"))
import build_app as b  # noqa: E402
import node_app  # noqa: E402


class BuildAppTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.dir = Path(temporary.name)
        (self.dir / "source").mkdir()

    def write(self, name, text=""):
        path = self.dir / "source" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def config(self, **settings):
        path = self.dir / "app.json"
        path.write_text(json.dumps({"start": ["node", "server.js"], **settings}))
        return b.load_config(path)

    def tar(self, *entries):
        path = self.dir / "in.tar"
        with tarfile.open(path, "w") as tar:
            for name, kind, value in entries:
                info = tarfile.TarInfo(name)
                info.type = kind
                if kind == tarfile.REGTYPE:
                    info.size = len(value)
                    tar.addfile(info, io.BytesIO(value))
                else:
                    info.linkname = value
                    tar.addfile(info)
        return path

    def copy(self, *entries, prefix="app"):
        source = self.tar(*entries)
        with b.Archive(self.dir / "out.tar") as archive:
            archive.archive(source, prefix)
        with tarfile.open(self.dir / "out.tar") as tar:
            return {item.name: item for item in tar}

    def test_installer_is_detected(self):
        for name, tool in (("requirements.txt", "pip"), ("yarn.lock", "yarn"), ("package-lock.json", "npm")):
            self.write(name)
            self.assertEqual(self.config()["install"], tool)
        (self.dir / "source/package-lock.json").unlink()
        self.write("yarn.lock", "# made by yarn\n\n__metadata:\n  version: 8\n")
        self.assertEqual(self.config()["install"], "yarn4")
        self.write("pnpm-lock.yaml")
        self.assertEqual(self.config()["install"], "pnpm")

    def test_bad_config_is_refused(self):
        self.write("yarn.lock")
        for bad in ({"start": "node server.js"}, {"directory": "../.."}, {"directory": "/etc"}, {"typo": 1},
                    {"env": {"A": "x\nRUN bad"}}, {"env": {"A B": "x"}}, {"build": ["npm run build"]},
                    {"source": "missing"}, {"install": "make"}):
            with self.assertRaises(b.BuildError, msg=str(bad)):
                self.config(**bad)

    def test_a_published_image_must_be_pinned_and_downloads_nothing(self):
        pinned = "example/server:1.2.3@sha256:" + "a" * 64
        config = self.config(install="image", base=pinned, start=["python3", "server.py"])
        text = b.dockerfile(config, config["base"])
        self.assertTrue(text.startswith(f"FROM {pinned}\n"))
        self.assertIn("USER 10001:10001", text)
        self.assertNotIn("RUN", text)
        self.assertNotIn("PATH=", text)  # The image keeps its own.
        self.assertIn('CMD ["python3", "-I"', text)
        self.assertIn('CMD ["node", "-e"', b.dockerfile(self.config(install="image", base=pinned, start=["node", "x.mjs"]), pinned))
        for bad in ({"install": "image"}, {"install": "image", "base": "example/server:latest"},
                    {"install": "image", "base": pinned + "\nRUN x"}, {"install": "image", "base": pinned, "build": [["make"]]},
                    {"install": "pip", "base": pinned}):
            with self.assertRaises(b.BuildError):
                self.config(start=["x"], **bad)

    def test_only_registered_real_apps_can_be_built(self):
        self.assertEqual(b.image_for("real-a"), "bughunter/real-a:1.0.0")
        for case in ("path-traversal-a-vulnerable", "hello-world-a", "nope"):
            with self.assertRaises(b.BuildError):
                b.image_for(case)

    def test_source_is_shared_only_for_proof_cases_and_never_runs(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "source"
            source.mkdir()
            (source / "a.js").write_text("1\n")
            calls = []
            done = mock.Mock(returncode=0)
            with mock.patch.object(b, "docker", side_effect=lambda *args, **options: calls.append(args) or done):
                self.assertFalse(b.share_source({"source": source}, "real-a", "image"))
                self.assertEqual(calls, [])
                self.assertTrue(b.share_source({"source": source}, "real-a-proof", "image"))
            command = calls[-1]
            for part in ("none", "--read-only", "ALL", "--pull=never"):
                self.assertIn(part, command)
            self.assertEqual(command[-1], "real-a-proof")
            self.assertEqual([path.name for path in Path(folder).iterdir()], ["source"])
            done.returncode = 1
            with mock.patch.object(b, "docker", return_value=done), self.assertRaisesRegex(b.BuildError, "start the project"):
                b.share_source({"source": source}, "real-a-proof", "image")

    def test_only_steps_of_app_builds_are_cleared(self):
        done, shown = mock.Mock(returncode=0, stderr=""), io.StringIO()
        with mock.patch.object(b, "docker", return_value=done) as asked, contextlib.redirect_stdout(shown):
            b.tidy()
            self.assertEqual(shown.getvalue(), "")
            done.returncode, done.stderr = 1, "no such filter"
            b.tidy()  # A build does not fail over this.
        self.assertIn("no such filter", shown.getvalue())
        command = asked.call_args.args
        self.assertEqual(command[:2], ("builder", "prune"))
        self.assertEqual((command[command.index("--filter") + 1], command[command.index("--max-used-space") + 1]), (f'description~="{b.APP_STEPS}"', b.KEPT_STEPS))
        def steps(text):
            """The names that Docker gives to the steps that are kept."""
            lines = [line for line in text.replace("\\\n", " ").splitlines() if re.match(r"(FROM|COPY|ADD|RUN|WORKDIR)\b", line)]
            return [f"[{number}/{len(lines)}] {line}" for number, line in enumerate(lines, 1) if not line.startswith("FROM")]
        app = steps(b.dockerfile(self.config(install="npm", start=["node", "x.js"]), "node"))
        self.assertEqual(len(app), 2)
        for step in app:
            self.assertRegex(step, b.APP_STEPS)
        for file in (ROOT / "docker").rglob("*Dockerfile*"):
            for step in steps(file.read_text(encoding="utf-8")):
                self.assertNotRegex(step, b.APP_STEPS)

    def test_plain_requirements_are_accepted(self):
        text = ("flask==3.0.0  # web\n\nuvicorn[standard]>=0.30,<1\nx~=1.0 ; python_version < '3.13'\n"
                "y==2 \\\n    --hash=sha256:abc\n")
        self.assertEqual(len(b.requirement_lines(text)), 4)

    def test_requirements_that_could_run_code_or_change_source_are_refused(self):
        for line in ("-e .", "--index-url https://evil.test", "-r other.txt", "git+https://x.test/y", "./local",
                     "x @ https://x.test/x.whl", "/tmp/x.whl", "x==1 --install-option=y",
                     "x==1 --index-url=https://evil.test",
                     "x==1 --hash=sha256:ab --index-url=https://evil.test", "x ; --pre"):
            with self.assertRaises(b.BuildError, msg=line):
                b.requirement_lines(line)

    def test_pyproject_dependencies_are_used(self):
        self.write("pyproject.toml", '[project]\nname="x"\ndependencies=["flask>=3"]\n')
        files, command, produced = b.install_plan(self.config())
        self.assertEqual(files, {"requirements.txt": b"flask>=3\n"})
        self.assertIn("--only-binary=:all:", command)
        self.assertEqual(produced, "deps")

    def test_postgres_is_one_more_pinned_package(self):
        self.write("requirements.txt", "flask>=3\n")
        files, _, _ = b.install_plan(self.config(postgres=True))
        self.assertEqual(files, {"requirements.txt": f"flask>=3\n{b.POSTGRES}\n".encode()})
        self.assertRegex(b.POSTGRES, r"==[0-9.]+$")
        for wrong in ({"postgres": "yes"}, {"postgres": True, "install": "npm"}):
            with self.assertRaisesRegex(b.BuildError, "postgres must be"):
                self.config(**wrong)

    def addons(self, *names, checksum=None):
        """What the download step takes out of a package with these add-ons."""
        work, packed = self.dir / "work", io.BytesIO()
        (work / "addons/postgresql_binaries").mkdir(parents=True, exist_ok=True)
        with tarfile.open(fileobj=packed, mode="w:gz") as tar:
            for name, text in {"bin/postgres": "server", "lib/libpq.so": "library", "share/tsearch_data/unaccent.rules": "rules", **{
                    place: text for n in names for place, text in ((f"share/extension/{n}.control", f"comment = 'x'\nmodule_pathname = '$libdir/{n}_code'\n"), (f"share/extension/{n}--1.0.sql", "sql"), (f"lib/{n}_code.so", "code"))}}.items():
                info = tarfile.TarInfo("postgresql-16-linux/" + name)
                info.size = len(text)
                tar.addfile(info, io.BytesIO(text.encode()))
        (work / "addons/postgresql_binaries/postgresql-16-linux.tar.gz").write_bytes(packed.getvalue())
        done = subprocess.run([sys.executable, "-I", "-c", b.TAKE_ADDONS, checksum or hashlib.sha256(packed.getvalue()).hexdigest()], cwd=work, capture_output=True, text=True)
        home = work / "deps/pixeltable_pgserver/pginstall"
        return done, {path.relative_to(home).as_posix() for path in home.rglob("*") if path.is_file()}

    def test_only_the_add_ons_of_postgres_are_taken(self):
        done, files = self.addons("ltree", "dblink", "plpgsql", "ltree_plpython3u", "uuid-ossp")
        self.assertEqual(done.returncode, 0, done.stderr)
        folder = "share/postgresql/extension"
        self.assertEqual(files, {f"{folder}/ltree.control", f"{folder}/ltree--1.0.sql", "lib/postgresql/ltree_code.so", "share/postgresql/tsearch_data/unaccent.rules",
                                 f"{folder}/uuid-ossp.control", f"{folder}/uuid-ossp--1.1.sql"})

    def test_add_ons_that_were_changed_are_refused(self):
        done, files = self.addons("ltree", checksum="0" * 64)
        self.assertIn("not the published ones", done.stderr)
        self.assertEqual((done.returncode, files), (1, set()))

    PIP = r"""
import pathlib, re, sys, zipfile
args = sys.argv[1:]
if args[0] == "download":
    place = pathlib.Path(args[args.index("--dest") + 1])
    (place / "asked.txt").write_text(" ".join(args[args.index("--dest") + 2:]))
    sys.exit()
if "--no-index" in args:  # The build step.
    name = pathlib.Path(args[-1]).name.split("-")[0]
    if name == "needs_c":
        sys.exit("error: no compiler")
    pathlib.Path("built", name).mkdir(parents=True); pathlib.Path("built", name, "code.py").write_text("")
    sys.exit()
empty = {}
for path in pathlib.Path("empty").iterdir():
    with zipfile.ZipFile(path) as box:
        empty[path.name.split("-")[0].replace("_", "-")] = path.name[:-len("-py3-none-any.whl")], box.read(next(n for n in box.namelist() if n.endswith("METADATA"))).decode()
todo = pathlib.Path("requirements.txt").read_text().splitlines()
for line in todo:
    name = re.match(r"[\w.-]+", line)[0].lower().replace("_", "-")
    if name in empty:
        pathlib.Path("deps", empty[name][0] + ".dist-info").mkdir(parents=True, exist_ok=True)
        todo += [found for found in re.findall("Requires-Dist: (.*)", empty[name][1]) if "extra ==" not in found]
    elif name != "ready":
        sys.exit(f"ERROR: No matching distribution found for {line}")
"""

    def packing(self, script, *args, published=(), requirements=""):
        """Run a script of the install step with a stand-in for pip, and for PyPI with these source packages."""
        packaging = next((place for place in map(Path, sys.path) if (place / "setuptools/_vendor/packaging/utils.py").is_file()), None)
        if not packaging:
            self.skipTest("needs the packaging module that comes with setuptools")
        work, index = self.dir / "work", {}
        (work / "deps").mkdir(parents=True, exist_ok=True)
        (work / "requirements.txt").write_text(requirements)
        (work / "pip.py").write_text(self.PIP)
        for name, version, texts in published:
            plain = io.BytesIO()
            with tarfile.open(fileobj=plain, mode="w") as tar:
                for place, text in {"setup.py": "raise SystemExit('this must never run')", **texts}.items():
                    info = tarfile.TarInfo(f"{name}-{version}/{place}")
                    info.size = len(text)
                    tar.addfile(info, io.BytesIO(text.encode()))
            packed = gzip.compress(plain.getvalue(), mtime=0)  # Without the time in it, the checksum is always the same.
            index.setdefault(name.replace("_", "-"), []).append((f"{name}-{version}.tar.gz", packed.hex(), hashlib.sha256(packed).hexdigest()))
        start = f"""
import io, json, sys, types, urllib.error, urllib.request
sys.path.append({str(packaging / "setuptools/_vendor")!r})
import packaging.requirements, packaging.specifiers, packaging.utils
sys.modules.update({{"pip": types.ModuleType("pip"), "pip._vendor": types.ModuleType("pip._vendor"), **{{"pip._vendor." + name: module for name, module in sys.modules.items() if name.startswith("packaging")}}}})
index = {index!r}
def answer(request, timeout):
    name = request.full_url.rstrip("/").split("/")[-1]
    for files in index.values():
        for file, data, _ in files:
            if file == name:
                return io.BytesIO(bytes.fromhex(data))
    if name not in index:
        raise urllib.error.HTTPError(request.full_url, 404, "", {{}}, None)
    return io.BytesIO(json.dumps({{"files": [{{"filename": file, "url": "https://files.pythonhosted.org/" + file, "hashes": {{"sha256": checksum}}}} for file, _, checksum in index[name]]}}).encode())
urllib.request.urlopen = answer
"""
        script = script.replace('"-m", "pip"', f"{str(work / 'pip.py')!r}")
        return subprocess.run([sys.executable, "-I", "-c", start + script, *args], cwd=work, capture_output=True, text=True), work, index

    def sources(self, published, requirements):
        return self.packing(b.FETCH_SOURCES, b.SOURCE_FOLDER, "install", published=published, requirements=requirements)

    def test_packages_that_exist_only_as_source_are_fetched_and_nothing_in_them_runs(self):
        published = [("old_one", "1.0", {}), ("old_one", "3.0", {}),
                     ("old_one", "1.4", {"setup.py": "raise SystemExit('this must never run')\nsetup(**dict(setup_requires=['scm_tool<7']))", "PKG-INFO": "Metadata-Version: 1.1\nName: old_one\n", "old_one.egg-info/requires.txt": "Helper>=2\nbad @ https://example.com/bad.tar.gz\n\n[more]\nother\n\n[:python_version < \"3\"]\nready\n"}),
                     ("helper", "2.5", {"PKG-INFO": "Metadata-Version: 2.1\nRequires-Dist: ready>=1\n", "pyproject.toml": "[build-system]\nrequires = ['hatchling', 'evil @ https://example.com/evil.tar.gz']\n"})]
        done, work, _ = self.sources(published, "ready==1\nold-one~=1.0\n")
        self.assertEqual((done.returncode, done.stderr), (0, ""), done.stdout)
        top = work / b.SOURCE_FOLDER
        self.assertEqual({path.relative_to(top).as_posix() for path in top.rglob("*") if path.is_file()}, {"old-one/old_one-1.4.tar.gz", "old-one/tools/asked.txt", "helper/helper-2.5.tar.gz", "helper/tools/asked.txt"})
        self.assertEqual([(top / name / "tools/asked.txt").read_text() for name in ("old-one", "helper")], ["setuptools wheel scm_tool<7 setuptools<81", "hatchling setuptools<81"])
        self.assertEqual([path.name for path in (work / "deps").iterdir()], [".bughound-sources"])  # The empty packages are gone.
        with zipfile.ZipFile(work / "empty/old_one-1.4-py3-none-any.whl") as box:
            self.assertEqual([line for line in box.read("old_one-1.4.dist-info/METADATA").decode().splitlines() if ":" in line][3:], ["Provides-Extra: more", "Requires-Dist: Helper>=2", 'Requires-Dist: other ; extra == "more"', 'Requires-Dist: ready ; (python_version < "3")'])

    def test_a_source_package_must_exist_fit_and_have_the_checksum_that_the_project_asks_for(self):
        published = [("old_one", "1.4", {})]
        for requirements, message in (("old-one==2\n", "No matching distribution found for old-one==2"), ("nowhere\n", "PyPI has no package named nowhere"), (f"old-one==1.4 --hash=sha256:{'0' * 64}\n", "another checksum")):
            with self.subTest(requirements):
                done, work, index = self.sources(published, requirements)
                self.assertNotEqual(done.returncode, 0)
                self.assertIn(message, done.stdout + done.stderr)
                shutil.rmtree(work)
        done, work, _ = self.sources(published, f"old-one==1.4 --hash=sha256:{index['old-one'][0][2]}\n")
        self.assertEqual(done.returncode, 0, done.stderr)
        empty = hashlib.sha256((work / "empty/old_one-1.4-py3-none-any.whl").read_bytes()).hexdigest()
        self.assertTrue((work / "requirements.txt").read_text().endswith(f" --hash=sha256:{empty}\n"))

    def test_source_packages_are_built_and_what_needs_a_compiler_is_named(self):
        for names, code in ((("fine",), 0), (("needs_c", "fine"), 1)):
            with self.subTest(names):
                for name in names:
                    (self.dir / "work" / b.SOURCE_FOLDER / name / "tools").mkdir(parents=True)
                    (self.dir / "work" / b.SOURCE_FOLDER / name / f"{name}-1.0.tar.gz").write_text("")
                done, work, _ = self.packing(b.BUILD_SOURCES, b.SOURCE_FOLDER)
                self.assertEqual(done.returncode, code, done.stderr)
                self.assertEqual({path.relative_to(work).as_posix() for path in (work / "deps").rglob("*") if path.is_file()}, {"deps/fine/code.py"})
                self.assertEqual("COULD NOT BUILD from source: needs_c-1.0.tar.gz. " in done.stderr, code == 1)

    def test_source_packages_are_built_without_a_network(self):
        self.write("requirements.txt", "flask>=3\n")
        for name, boxes in (("deps/flask/app.py", ["bughunter_build_egress"]), (b.SOURCE_FOLDER + "/old/old-1.0.tar.gz", ["bughunter_build_egress", "none"])):
            packed, used = self.tar((name, tarfile.REGTYPE, b"x")).read_bytes(), []
            box = mock.MagicMock()
            box.return_value.__enter__.return_value.fetch.side_effect = lambda folder, path: path.write_bytes(packed)
            with self.subTest(name), mock.patch.multiple(b, stop_neighbours=mock.Mock(return_value=[]), public_address=mock.Mock(return_value="1.2.3.4"), Box=box):
                b.download(self.config(install="pip"), "image", ["pypi.org"], self.dir)
                used = [call.args[1] for call in box.call_args_list]
                self.assertEqual(used, boxes)
                self.assertEqual(box.return_value.__exit__.call_count, len(boxes))
            (self.dir / "packages.sha256").unlink()

    def test_an_app_gets_only_the_databases_that_it_asks_for(self):
        self.write("requirements.txt", "flask>=3\n")
        self.write("package.json", "{}")
        self.write("package-lock.json", "{}")
        for settings, wanted in (({}, None), ({"redis": True, "python": "3.12"}, None), ({"postgres": True, "python": "3.13"}, [b.ADDONS]), ({"install": "npm", "node": "24", "redis": True}, [b.REDIS]),
                                 ({"install": "npm", "node": "24", "postgres": True, "redis": True}, [b.POSTGRES, b.REDIS, b.ADDONS])):
            ran = []
            with self.subTest(settings), mock.patch.multiple(b, have=mock.DEFAULT, stop_neighbours=mock.Mock(return_value=[]), public_address=mock.Mock(return_value="1.2.3.4"), Box=mock.DEFAULT) as fake:
                fake["Box"].return_value.__enter__.return_value.run.side_effect = lambda command, *_, **__: ran.append(command)
                self.assertEqual(b.databases(self.config(**{"install": "pip", **settings}), self.dir), wanted is not None)
            self.assertEqual([word for command in ran for word in command if "==" in word and " " not in word], wanted or [])
        self.assertEqual(len(b.ADDONS_SHA256), 2)

    def test_redis_is_one_more_pinned_package_for_some_versions(self):
        self.write("requirements.txt", "flask>=3\n")
        files, _, _ = b.install_plan(self.config(postgres=True, redis=True, python="3.12"))
        self.assertEqual(files, {"requirements.txt": f"flask>=3\n{b.POSTGRES}\n{b.REDIS}\n".encode()})
        self.assertRegex(b.REDIS, r"==[0-9.]+$")
        self.assertTrue(set(b.REDIS_PYTHONS) <= set(b.PYTHONS))
        for wrong, words in (({"redis": "yes"}, "redis must be"), ({"redis": True, "install": "npm"}, "redis must be"), ({"redis": True}, "redis only works"), ({"redis": True, "python": "3.14"}, "redis only works")):
            with self.assertRaisesRegex(b.BuildError, words):
                self.config(**wrong)
        self.config(redis=False, python="3.14")

    def test_requirements_must_stay_in_the_snapshot(self):
        (self.dir / "outside.txt").write_text("flask")
        with self.assertRaises(b.BuildError):
            b.install_plan(self.config(install="pip", requirements="../outside.txt"))

    def test_node_installs_never_run_scripts_or_send_registry_settings(self):
        self.write("package.json", "{}")
        self.write(".npmrc", "registry=https://evil.test")
        for lock in ("yarn.lock", "package-lock.json"):
            self.write(lock, "{}")
            files, command, _ = b.install_plan(self.config())
            self.assertIn("--ignore-scripts", command)
            self.assertEqual(set(files), {"package.json", lock})

    def test_lockfile_is_required(self):
        self.write("package.json", "{}")
        with self.assertRaises(b.BuildError):
            b.install_plan(self.config(install="npm"))

    def workspace(self, asked="pnpm@12.4.1+sha512.abc"):
        self.write("package.json", json.dumps({"packageManager": asked, "workspaces": ["apps/*"]}))
        self.write("apps/api/package.json", '{"name": "api"}')
        self.write("patches/one.patch", "a patch")
        for unwanted in (".npmrc", ".pnpmfile.cjs", ".yarn/releases/evil.cjs", ".yarn/plugins/evil.cjs", "apps/api/.npmrc", "apps/api/node_modules/x/package.json"):
            self.write(unwanted, "registry=https://evil.test")

    def test_pnpm_and_yarn_4_never_run_or_send_code(self):
        self.workspace()
        self.write(".yarnrc.yml", "yarnPath: .yarn/releases/evil.cjs\nplugins:\n  - path: evil.cjs\nnpmRegistryServer: https://evil.test\ncatalog:\n  react: ^19\n")
        sent = {"app/package.json", "app/apps/api/package.json", "app/patches/one.patch"}
        self.write("yarn.lock", "__metadata:\n")
        files, command, produced = b.install_plan(self.config())
        self.assertEqual((set(files), produced), (sent | {"app/yarn.lock", "app/.yarnrc.yml"}, "app"))
        self.assertEqual(files["app/.yarnrc.yml"], b"catalog:\n  react: ^19\n")
        self.assertEqual(command[-3:], ["install", "--immutable", "--mode=skip-build"])
        self.write("apps/api/package.json", '{"name": "@shop/api", "scripts": {"postinstall": "node evil.js"}}')
        self.write("package.json", '{"name": "shop"}')
        files, command, _ = b.install_plan(self.config(only=["apps/api"]))
        self.assertEqual(command[-5:], ["workspaces", "focus", "shop", "@shop/api", "--production"])
        self.assertEqual(files["app/apps/api/package.json"], b'{"name": "@shop/api"}')
        self.write("apps/api/package.json", '{"name": "--evil"}')
        with self.assertRaises(ValueError):
            b.install_plan(self.config(only=["apps/api"]))
        self.write("pnpm-lock.yaml")
        self.write("pnpm-workspace.yaml")
        files, command, _ = b.install_plan(self.config(only=["apps/api"]))
        self.assertEqual(set(files), sent | {"app/pnpm-lock.yaml", "app/pnpm-workspace.yaml"})
        for option in ("--frozen-lockfile", "--ignore-scripts", "--ignore-pnpmfile", "--prod", "./apps/api..."):
            self.assertIn(option, command)
        self.assertNotIn("--prod", b.install_plan(self.config(dev=True))[1])

    def test_pnpm_gets_the_one_setting_that_its_lockfile_insists_on(self):
        self.workspace()
        wanted = "--config.inject-workspace-packages=true"
        for lock, passed in (("lockfileVersion: '9.0'\n\nsettings:\n  autoInstallPeers: true\n  injectWorkspacePackages: true\n\noverrides:\n  a: 1\n", True),
                             ("settings:\r\n  injectWorkspacePackages: true\r\n", True),
                             ("settings:\n  injectWorkspacePackages: false\n", False),
                             ("settings:\n  autoInstallPeers: true\n\noverrides:\n  injectWorkspacePackages: true\n", False),
                             ("", False)):
            self.write("pnpm-lock.yaml", lock)
            files, command, _ = b.install_plan(self.config(only=["apps/api"]))
            self.assertEqual([part for part in command if part.startswith("--config")], [wanted] if passed else [], lock)
            self.assertNotIn("app/.npmrc", files)

    def test_pnpm_puts_packages_in_one_flat_folder_if_the_project_asks_for_it(self):
        self.workspace()
        self.write("pnpm-lock.yaml")
        flat, hoist = "--config.node-linker=hoisted", "--config.shamefully-hoist=true"
        for npmrc, settings, wanted in (("registry=https://evil.test\nnode-linker=hoisted\n", "", [flat]), ("node-linker = \"hoisted\"\r\n", "", [flat]), ("shamefully-hoist=true", "", [hoist]),
                                        ("", "packages:\n  - apps/*\nnodeLinker: hoisted\n", [flat]), ("node-linker=hoisted", "nodeLinker: hoisted\nshamefullyHoist: true", [flat, hoist]),
                                        ("# node-linker=hoisted\nnode-linker=isolated\nshamefully-hoist=false", "other:\n  nodeLinker: hoisted", []), ("node-linker=hoisted --registry=https://evil.test", "", [])):
            self.write(".npmrc", npmrc)
            self.write("pnpm-workspace.yaml", settings)
            files, command, _ = b.install_plan(self.config(only=["apps/api"]))
            self.assertEqual([part for part in command if part.startswith("--config")], wanted, (npmrc, settings))
            self.assertNotIn("evil", " ".join(command))
            self.assertNotIn("app/.npmrc", files)

    def test_the_install_tool_is_pinned_by_checksum(self):
        self.workspace()
        self.write("pnpm-lock.yaml")
        source = self.dir / "source"
        self.assertEqual(node_app.tool(self.config(), source), "pnpm11")
        for asked in ("pnpm@9.1.0", "yarn@4.0.0", None):
            self.write("package.json", json.dumps({"packageManager": asked}))
            self.assertEqual(node_app.tool(self.config(), source), "pnpm10")
        for name, (package, version, checksum, _, command) in node_app.TOOLS.items():
            lock = json.loads(node_app.tool_files(name)["tool/package-lock.json"])["packages"][f"node_modules/{package}"]
            self.assertEqual((lock["version"], lock["integrity"], list(lock["bin"])), (version, checksum, [command]))
            self.assertRegex(checksum, r"^sha512-[A-Za-z0-9+/]{86}==$")

    def test_the_exact_version_of_the_tool_does_not_matter(self):
        path = self.write("package.json", json.dumps({"name": "shop", "packageManager": "pnpm@12.4.1", "devEngines": {"packageManager": {"name": "pnpm"}}, "engines": {"node": ">=24", "pnpm": "12.4.1"}}))
        self.write("pnpm-lock.yaml")
        wanted = {"name": "shop", "engines": {"node": ">=24"}}
        self.assertEqual(json.loads(node_app.any_version(path)), wanted)
        self.assertEqual(json.loads(b.install_plan(self.config())[0]["app/package.json"]), wanted)
        self.assertEqual(node_app.tool(self.config(), self.dir / "source"), "pnpm11")

    def test_only_some_parts_bring_the_packages_that_the_top_file_names(self):
        self.write("package.json", '{"name": "shop", "dependencies": {"@shop/text": "workspace:*"}}')
        self.write("apps/api/package.json", '{"name": "@shop/api"}')
        for lock, text, wanted in (("pnpm-lock.yaml", "", ["--filter", "./apps/api...", "--filter", "{.}..."]), ("yarn.lock", "__metadata:\n  version: 8\n", ["workspaces", "focus", "shop", "@shop/api", "--production"])):
            path = self.write(lock, text)
            config = self.config(only=[".", "apps/api"])
            command = node_app.command(config, self.dir / "source")
            self.assertEqual(command[2:2 + len(wanted)], wanted)
            path.unlink()

    def test_an_npm_project_with_several_packages_comes_back_whole(self):
        self.workspace()
        self.write("package-lock.json", "{}")
        files, command, produced = b.install_plan(self.config(only=["apps/api"]))
        self.assertEqual((set(files), produced), ({"app/package.json", "app/apps/api/package.json", "app/patches/one.patch", "app/package-lock.json"}, "app"))
        self.assertIn("--ignore-scripts", command)
        self.assertIn("--workspace=apps/api", command)

    def test_node_settings_are_checked(self):
        self.workspace()
        self.write("pnpm-lock.yaml")
        self.config(node="24", postgres=True, redis=True, writable=["data"])
        for wrong in ({"node": "18"}, {"node": 24}, {"postgres": True}, {"only": ["../out"]}, {"only": ["apps/none"]}, {"only": "apps/api"},
                      {"writable": ["../out"]}, {"writable": ["/etc"]}, {"writable": ["."]}, {"writable": ["package.json"]}):
            with self.assertRaises(b.BuildError, msg=str(wrong)):
                self.config(**wrong)
        with self.assertRaises(b.BuildError):
            self.config(install="pip", node="24")

    def test_only_packages_with_c_code_and_no_program_are_compiled(self):
        names = ["node_modules/better-sqlite3/binding.gyp", "node_modules/argon2/binding.gyp", "node_modules/argon2/prebuilds/linux-x64/argon2.node",
                 "app/node_modules/.pnpm/bcrypt@5/node_modules/bcrypt/binding.gyp", "node_modules/node-gyp/gyp/data/binding.gyp", "node_modules/@a/b/binding.gyp"]
        self.assertEqual(node_app.to_compile(names), ["app/node_modules/.pnpm/bcrypt@5/node_modules/bcrypt", "node_modules/@a/b", "node_modules/better-sqlite3"])

    def test_a_folder_that_must_be_written_becomes_a_link_and_keeps_its_files(self):
        self.write("server/data/first.txt", "shipped")
        self.write("server/database.js", "code")
        with b.Archive(self.dir / "out.tar") as archive:
            archive.writable("root/app", "server/data")
            archive.folder(self.dir / "source", "root/app")
        with tarfile.open(self.dir / "out.tar") as tar:
            self.assertEqual(tar.getmember("root/app/server/data").linkname, "/tmp/writable/server/data")
            self.assertEqual(tar.extractfile("root/opt/bughunter/writable/server/data/first.txt").read(), b"shipped")
            self.assertIn("root/app/server/database.js", tar.getnames())
            self.assertNotIn("root/app/server/data/first.txt", tar.getnames())

    def test_a_node_image_finds_its_programs(self):
        self.workspace()
        self.write("pnpm-lock.yaml")
        text = b.dockerfile(self.config(node="24"), "node@sha256:1", {"PRISMA_SCHEMA_ENGINE_BINARY": "/deps/prisma/schema-engine"})
        self.assertIn('PATH="/app/node_modules/.bin:/deps/tool/node_modules/.bin:', text)
        self.assertIn('PRISMA_SCHEMA_ENGINE_BINARY="/deps/prisma/schema-engine"', text)
        self.assertNotRegex(text, r"(?m)^(RUN|ADD)\b")

    def test_linked_packages_are_installed_together(self):
        self.write("package.json", "{}")
        self.write("packages/one/package.json", '{"name": "one"}')
        self.write("packages/one/.npmrc", "registry=https://evil.test")
        config = self.config(install="npm", workspaces=["packages/one"], dev=True)
        files, command, produced = b.install_plan(config)
        self.assertEqual(set(files), {"app/package.json", "app/packages/one/package.json"})
        self.assertEqual((command[:3], produced), (["npm", "install", "--ignore-scripts"], "app"))
        self.assertIn("--include=dev", command)
        self.write("package-lock.json", "{}")
        self.assertEqual(b.install_plan(config)[1][1], "ci")
        for bad in (["../out"], ["/etc"], ["packages/none"], []):
            with self.assertRaises(b.BuildError, msg=str(bad)):
                self.config(install="npm", workspaces=bad)
        with self.assertRaises(b.BuildError):
            self.config(install="yarn", workspaces=["packages/one"])

    def test_a_link_between_packages_survives_and_the_source_wins(self):
        (self.dir / "source").joinpath("package.json").write_text("mine")
        packages = self.tar(("app/package.json", tarfile.REGTYPE, b"theirs"), ("app/node_modules/one", tarfile.SYMTYPE, "../packages/one"))
        with b.Archive(self.dir / "out.tar") as archive:
            archive.folder(self.dir / "source", "root/app")
            archive.archive(packages, "root")
        with tarfile.open(self.dir / "out.tar") as tar:
            self.assertEqual(tar.extractfile("root/app/package.json").read(), b"mine")
            self.assertEqual(tar.getmember("root/app/node_modules/one").linkname, "../packages/one")

    def test_code_never_runs_with_a_network(self):
        with mock.patch.object(b.containers, "FIREWALL", Path(__file__)):
            download = b.container_command("image", "bughunter_build_egress")
            offline = b.container_command("image", "none")
        self.assertTrue(all("noexec" in v for v in download if v.startswith(("/work:", "/tmp:"))))
        self.assertTrue(all(v.endswith(",exec") for v in offline if v.startswith(("/work:", "/tmp:"))))
        self.assertEqual(offline[offline.index("--network") + 1], "none")
        self.assertIn("app:127.0.0.1", offline)
        self.assertNotIn("--hostname", download)
        for command in (download, offline):
            for flag in ("--read-only", "runsc", "ALL", "no-new-privileges:true", "10001:10001", "--pull=never"):
                self.assertIn(flag, command)
            self.assertFalse({"-v", "--volume", "--mount", "--privileged", "--gpus"} & set(command))

    def test_a_big_app_gets_more_room_but_never_most_of_the_computer(self):
        for gigabytes, wanted, compiler in ((0, 4096, 2048), (4, 4096, 2048), (8, 4915, 2048), (12, 7372, 2948), (16, 9830, 3932), (64, 10240, 4096)):
            with mock.patch.object(b.containers, "docker", lambda: {"MemTotal": gigabytes * 1024**3, "Runtimes": {"runsc": {}}} if gigabytes else {}):
                command = b.container_command("image", "none")
                self.assertEqual(b.heap(), f"--max-old-space-size={compiler}")
            self.assertEqual(command[command.index("--memory") + 1], f"{wanted}m")
            rooms = [int(re.search(r"size=(\d+)m,", part)[1]) for part in command if part.startswith(("/work:", "/tmp:"))]
            self.assertEqual(rooms, [wanted * 6 // 10] * 2)
            self.assertGreaterEqual(min(rooms), 2048)  # What every app had before.

    def test_archive_keeps_files_and_safe_links(self):
        out = self.copy(("m/bin/x", tarfile.SYMTYPE, "../x/cli.js"), ("m/x/cli.js", tarfile.REGTYPE, b"hi"),
                        ("m/hard.js", tarfile.LNKTYPE, "m/x/cli.js"))
        self.assertEqual(out["app/m/bin/x"].linkname, "../x/cli.js")
        self.assertTrue(out["app/m/hard.js"].isreg())
        self.assertEqual(out["app/m/hard.js"].size, 2)
        self.assertEqual({item.uid for item in out.values()}, {b.UID})

    def test_a_link_gets_the_file_that_was_packed_before_it(self):
        out = self.copy(("m/a.js", tarfile.REGTYPE, b"old"), ("m/b.js", tarfile.LNKTYPE, "m/a.js"), ("m/c.js", tarfile.LNKTYPE, "./m/b.js"),
                        ("n/a.js", tarfile.REGTYPE, b"other"), ("n/b.js", tarfile.LNKTYPE, "n/a.js"))
        self.assertEqual({name: item.size for name, item in out.items() if name.endswith(".js")}, {"app/m/a.js": 3, "app/m/b.js": 3, "app/m/c.js": 3, "app/n/a.js": 5, "app/n/b.js": 5})
        for entries in ((("b", tarfile.LNKTYPE, "a"), ("a", tarfile.REGTYPE, b"later")), (("d", tarfile.DIRTYPE, ""), ("b", tarfile.LNKTYPE, "d")), (("b", tarfile.LNKTYPE, "b"),)):
            with self.assertRaisesRegex(b.BuildError, "broken link"):
                self.copy(*entries)

    def test_no_link_makes_python_search_the_whole_archive(self):
        with mock.patch.object(tarfile.TarFile, "_getmember", side_effect=AssertionError("searched")):
            self.assertEqual(self.copy(("m/a.js", tarfile.REGTYPE, b"old"), ("m/b.js", tarfile.LNKTYPE, "m/a.js"))["app/m/b.js"].size, 3)

    def test_archive_refuses_escapes_and_special_files(self):
        for entry in (("../x", tarfile.REGTYPE, b""), ("/etc/x", tarfile.REGTYPE, b""),
                      ("a", tarfile.SYMTYPE, "/etc/passwd"), ("a/b", tarfile.SYMTYPE, "../../x"),
                      ("a", tarfile.LNKTYPE, "missing"), ("a", tarfile.CHRTYPE, ""), ("a", tarfile.FIFOTYPE, "")):
            with self.assertRaises(b.BuildError, msg=str(entry)):
                self.copy(entry)

    def test_archive_size_limit(self):
        old, b.MAX_BYTES = b.MAX_BYTES, 3
        self.addCleanup(setattr, b, "MAX_BYTES", old)
        with self.assertRaisesRegex(b.BuildError, "limit"):
            self.copy(("a", tarfile.REGTYPE, b"four"))

    def test_dockerfile_only_copies(self):
        self.write("requirements.txt", "flask")
        self.write("api/x")
        text = b.dockerfile(self.config(directory="api", env={"A": 'q"$HOME'}, install="pip"), "python@sha256:1")
        self.assertNotRegex(text, r"(?m)^(RUN|ADD)\b")
        self.assertIn('ENV A="q\\"\\$HOME"\n', text)
        self.assertIn('WORKDIR "/app/api"', text)
        self.assertIn("USER 10001:10001", text)
        self.assertIn("HEALTHCHECK", text)
        self.assertNotIn("PYTHONPATH", text)  # Packages must not replace the standard library.
        self.assertTrue(text.startswith("FROM python@sha256:1\n"))

    def test_full_build_includes_every_practice_app(self):
        for script in ("build.sh", "repeat.sh"):
            self.assertIn("--profile proof-cases build", (ROOT / "setup" / script).read_text())

    def test_every_practice_app_has_the_programs_its_case_names(self):
        cases = json.loads((ROOT / "docker/manager/cases.json").read_text())["cases"]
        for name, case in cases.items():
            if not case["source"] or case["source"].startswith("real/"):
                continue
            for key in ("seed_program", "check_program"):
                if case.get(key):
                    with self.subTest(case=name, key=key):
                        self.assertTrue((ROOT / "docker/cases" / case["source"]).parent.joinpath(Path(case[key]).name).is_file())


if __name__ == "__main__":
    unittest.main()
