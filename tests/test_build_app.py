"""Unit tests for setup/build_app.py. No containers or network."""
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "setup"))
import build_app as b  # noqa: E402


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
        self.write("pnpm-lock.yaml")
        with self.assertRaisesRegex(b.BuildError, "pnpm"):
            self.config()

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
        download = b.container_command("image", "bughunter_build_egress")
        offline = b.container_command("image", "none")
        self.assertTrue(all("noexec" in v for v in download if v.startswith(("/work:", "/tmp:"))))
        self.assertTrue(all(v.endswith(",exec") for v in offline if v.startswith(("/work:", "/tmp:"))))
        self.assertEqual(offline[offline.index("--network") + 1], "none")
        for command in (download, offline):
            for flag in ("--read-only", "runsc", "ALL", "no-new-privileges:true", "10001:10001", "--pull=never"):
                self.assertIn(flag, command)
            self.assertFalse({"-v", "--volume", "--mount", "--privileged", "--gpus"} & set(command))

    def test_archive_keeps_files_and_safe_links(self):
        out = self.copy(("m/bin/x", tarfile.SYMTYPE, "../x/cli.js"), ("m/x/cli.js", tarfile.REGTYPE, b"hi"),
                        ("m/hard.js", tarfile.LNKTYPE, "m/x/cli.js"))
        self.assertEqual(out["app/m/bin/x"].linkname, "../x/cli.js")
        self.assertTrue(out["app/m/hard.js"].isreg())
        self.assertEqual(out["app/m/hard.js"].size, 2)
        self.assertEqual({item.uid for item in out.values()}, {b.UID})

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
