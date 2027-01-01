"""Automatic setup with a scripted model and no containers. Nothing leaves this machine."""
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "hunter"), str(ROOT / "setup"), str(ROOT / "tests")]
import auto_setup
import llm
import prepare
import snapshot
from test_loop import call, reply

LOGIN = {"path": "/login", "json": {"name": "a"}, "save": {"TOKEN_A": "json:t"}}
ACCOUNTS = {"start": ["python3", "app.py"], "ready": "/", "hunter": ["TOKEN_A"], "other": ["TOKEN_B"],
            "steps": [LOGIN, {**LOGIN, "json": {"name": "b", "password": "{password_b}"}, "save": {"TOKEN_B": "json:t"}}, {"path": "/notes?key=${TOKEN_A}", "json": {"text": "mine"}}],
            "plant": [{"path": "/notes?key=${TOKEN_B}", "json": {"text": "{secret}"}}],
            "checks": [{"path": "/notes?key=${TOKEN_B}", "secret": True}, {"path": "/notes?key=${TOKEN_A}", "secret": False}]}


class AutoSetupTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        (self.root / "repo").mkdir()
        (self.root / "repo/app.py").write_text("print('hello')\n")
        (self.root / "repo/requirements.txt").write_text("flask>=3\n")
        snapshot.create(self.root / "repo", self.root / "snap")
        (self.root / "out").mkdir()
        self.setup = auto_setup.Setup(self.root / "snap", self.root / "out", tries=3)
        self.ran = []

    def tried(self, *results, app=None, accounts=ACCOUNTS):
        results = list(results)

        def tail(command, seconds, data=None, stop=None):
            self.ran.append(command)
            return results.pop(0)
        with mock.patch.object(auto_setup, "tail", tail), mock.patch("builtins.print"):
            return self.setup.answer({"app": app or {}, "accounts": accounts, "notes": "Send `?key=TOKEN_A`."})

    def test_a_pass_leaves_a_setup_like_one_made_by_hand(self):
        answer = self.tried((0, ""), (0, ""))
        self.assertTrue(answer["ok"])
        config = auto_setup.build_app.load_config(self.root / "out/app.json")
        self.assertEqual((config["case"], config["start"][1]), ("project-access", "/opt/bughunter/start.py"))
        self.assertEqual({p.name for p in (self.root / "out/proof").iterdir()}, {"accounts.json", "seed.py", "start.py"})
        import hunt
        saved = hunt.load_config(self.root / "out/hunt.json")
        self.assertEqual(saved["cases"], {"idor": "project-access"})
        self.assertIn("`TOKEN_A`", saved["notes"])
        self.assertIn("/notes?key=${TOKEN_B}", saved["notes"])

    def test_the_model_is_reminded_once_of_a_sign_in_service(self):
        (self.root / "snap/source/login.py").write_text('import os\nplace = os.getenv("OIDC_DISCOVERY_URL")\n')
        read = lambda name: json.loads((self.root / "out" / name).read_text())
        answer = self.tried((0, ""), (0, ""))
        self.assertEqual((answer["ok"], answer["kept"], answer["left"]), (False, True, 3))
        self.assertIn("`OIDC_DISCOVERY_URL` in `login.py`, line 2", answer["text"])
        self.assertIn('"json": {"verified": true, "at": "${PAGE_D}"}', answer["text"])
        with_it = {**ACCOUNTS, "env": {"OIDC_DISCOVERY_URL": "http://127.0.0.1:1026/.well-known/openid-configuration"}}
        answer = self.tried((1, "the app stopped"), accounts=with_it)
        self.assertEqual((answer["ok"], answer["left"], "kept" in answer), (False, 2, False))
        self.assertIn("env", read("proof/accounts.json"))
        self.setup.finish()  # The model ends here, so what passed before counts.
        self.assertEqual((read("proof/accounts.json"), read("tries/1.json")["ok"], read("tries/2.json")["ok"]), (ACCOUNTS, True, False))
        auto_setup.build_app.load_config(self.root / "out/app.json")
        answer = self.tried((0, ""), accounts=with_it)
        self.assertEqual((answer["ok"], auto_setup.connected(with_it), auto_setup.connected(ACCOUNTS)), (True, True, False))
        self.setup.finish()
        self.assertEqual(read("proof/accounts.json"), with_it)

    def test_no_reminder_where_there_is_nothing_to_connect(self):
        source = self.root / "snap/source"
        for file, text in (("a.py", 'OIDC_REDIRECT_URI = OAUTH_CALLBACK_URL = GOOGLE_OAUTH_TOKEN_URL = ""'), ("b.py", 'DATABASE_URL = "oidc"; oidc_url = CUSTOM_PROCESSOR_URL = SSO_LOGO_URL = 1'), ("tests/c.py", "OIDC_ISSUER = 1"), ("notes.txt", "OIDC_ISSUER")):
            (source / file).parent.mkdir(exist_ok=True)
            (source / file).write_text(text)
        self.assertEqual(auto_setup.sign_in_settings(source), {})
        (source / ".env.example").write_text("A=1\nKEYCLOAK_ISSUER=\nOIDC_WELLKNOWN_URL=\nOIDC_SERVER_URL=\nSSO_OIDC_AUTHORITY=\n")
        self.assertEqual(auto_setup.sign_in_settings(source), {"KEYCLOAK_ISSUER": (".env.example", 2), "OIDC_WELLKNOWN_URL": (".env.example", 3), "OIDC_SERVER_URL": (".env.example", 4), "SSO_OIDC_AUTHORITY": (".env.example", 5)})
        message = lambda notes, **more: {"accounts": {**ACCOUNTS, **more}, "notes": notes}
        self.assertIn("KEYCLOAK_ISSUER", self.setup.left_out(message("Fine.")))
        self.assertEqual(self.setup.left_out(message("OpenID Connect is left out, because it needs HTTPS.")), "")
        self.assertEqual(self.setup.left_out(message("Fine.", start=["sh", "-c", "ISSUER=http://127.0.0.1:1026 app"])), "")

    def test_the_model_sees_which_build_commands_ran(self):
        self.assertIn("ran: none.", self.tried((0, ""), (1, "no dist/main.js"))["text"])
        self.assertIn("ran: make a; sh -c cd b.", self.tried((0, ""), (1, "x"), app={"build": [["make", "a"], ["sh", "-c", "cd b\nmake"]]})["text"])

    def test_the_app_is_only_built_again_when_its_install_changes(self):
        self.tried((0, ""), (1, "login failed"))
        self.assertTrue(self.tried((0, ""))["ok"])
        self.assertEqual(sum("--try" in command for command in self.ran), 1)

    def test_a_failed_build_is_reported_and_tried_again(self):
        first = self.tried((1, "no such package"))
        self.assertEqual((first["ok"], first["left"]), (False, 2))
        self.assertIn("no such package", first["text"])
        self.assertTrue(self.tried((0, ""), (0, ""))["ok"])

    def test_mistakes_that_never_ran_do_not_cost_a_try_but_have_a_limit(self):
        for number in range(1, auto_setup.MAX_CHECKS + 1):
            answer = self.tried(app={"nonsense": 1})
            self.assertEqual(answer["left"], 3 if number < auto_setup.MAX_CHECKS else 0)
        self.assertEqual(self.ran, [])

    def test_the_python_version_is_one_of_the_pinned_images(self):
        self.assertIn("python must be one of", self.tried(app={"python": "2.7"})["text"])
        self.assertTrue(self.tried((0, ""), (0, ""), app={"python": "3.13"})["ok"])
        images = auto_setup.build_app.base_images()
        for version, name in auto_setup.build_app.PYTHONS.items():
            self.assertRegex(images[name], rf"^python:{version}\.[0-9]+-slim-trixie@sha256:[0-9a-f]{{64}}$")
        newest = images[auto_setup.build_app.PYTHONS[max(auto_setup.build_app.PYTHONS, key=lambda version: int(version.split(".")[1]))]]
        self.assertIn(f"FROM {newest}\n", (auto_setup.ROOT / "docker/agent/Dockerfile").read_text())  # Or the agent cannot read what these apps are written in.

    def test_a_node_app_uses_its_lockfile_and_its_own_settings(self):
        (self.root / "snap/source/server").mkdir()
        (self.root / "snap/source/server/package-lock.json").write_text("{}")
        self.assertTrue(self.tried((0, ""), (0, ""), app={"node": "24", "directory": "server", "dev": True, "postgres": True})["ok"])
        config = auto_setup.build_app.load_config(self.root / "out/app.json")
        self.assertEqual((config["install"], config["start"]), ("npm", ["python3", "/opt/bughunter/start.py"]))
        for wrong in ({"node": "24", "directory": "server", "packages": ["flask"]}, {"dev": True}):
            self.assertIn("app may only have", self.tried(app=wrong)["text"])

    def test_the_model_reads_about_python_or_node_but_not_both(self):
        python, node = prepare.prompt("python"), prepare.prompt("node")
        for text, has, has_not in ((python, "requires-python", "package-lock.json"), (node, "package-lock.json", "requires-python")):
            self.assertIn(has, text)
            self.assertNotIn(has_not, text)
            self.assertNotRegex(text, r"\{(language|stand_in)\}|\n---\n")
            self.assertIn("not available here", text)
        self.assertEqual(prepare.language(self.root / "snap"), "python")
        for name, text in (("server.js", "app.get('/a', (req, res) => res.send(1));\napp.post('/b', (req, res) => res.send(2));\n"), ("tool.py", "print(1)\n")):
            (self.root / "snap/source" / name).write_text(text)
        self.assertEqual(prepare.language(self.root / "snap"), "node")

    def test_bad_suggestions_never_reach_docker(self):
        for app, accounts, words in (({"base": "evil:1"}, ACCOUNTS, "app may only have"), ({"install": "image"}, ACCOUNTS, "app may only have"),
                                     ({"proof_files": "/"}, ACCOUNTS, "app may only have"), ({"directory": "../.."}, ACCOUNTS, "directory must be"),
                                     ({}, {**ACCOUNTS, "hunter": ["TOKEN_B"]}, "Not tried"), ({}, {**ACCOUNTS, "steps": 3}, "Not tried")):
            with self.subTest(words):
                self.setup.left = 3
                self.assertIn(words, self.tried(app=app, accounts=accounts)["text"])
        self.assertEqual(self.ran, [])

    def test_the_check_runs_locked_down_and_without_a_network(self):
        with mock.patch.object(auto_setup.containers, "FIREWALL", Path(__file__)):
            command = " ".join(auto_setup.check_command("image"))
        for part in ("--network none", "--runtime runsc", "--read-only", "--cap-drop ALL", "no-new-privileges:true", "--user 10001:10001"):
            self.assertIn(part, command)
        for name, flag in (("Memory", "memory"), ("PidsLimit", "pids-limit")):  # The same as in a hunt, or a setup could pass here and fail there.
            self.assertIn(f"--{flag} {__import__('re').search(rf'"{name}": ([0-9]+) if heavy', (ROOT / 'hunter/manager.py').read_text())[1]} ", command)
        self.assertNotRegex(command, r"--volume|--mount|-v |--privileged|--env [A-Z_]*KEY")
        self.assertIn("--hostname app --add-host app:127.0.0.1", command)  # Some apps look up their own name when they start.

    def test_long_output_and_slow_programs_are_cut_off(self):
        code, text = auto_setup.tail([sys.executable, "-c", "print('x' * 10**6 + 'end')"], 20)
        self.assertEqual((code, len(text), text.strip()[-3:]), (0, auto_setup.SHOWN, "end"))
        code, text = auto_setup.tail([sys.executable, "-c", "import time; time.sleep(30)"], 0.5)
        self.assertEqual(code, 1)
        self.assertIn("Stopped after", text)

    def talk(self, replies, answers):
        replies, sent = list(replies), io.StringIO()
        config = llm.load_config()
        config["roles"]["setup"].update(cap_usd=5)
        client = llm.Client(self.root / "cost.jsonl", config, sleep=lambda _: None)
        with mock.patch.dict("os.environ", {"OPENROUTER_API_KEY": "FAKE"}), mock.patch.object(client, "_send", lambda *_: replies.pop(0)):
            passed = prepare.run(client, self.root / "snap", self.root / "run", sent, io.StringIO("".join(json.dumps(a) + "\n" for a in answers)))
        return passed, [json.loads(line) for line in sent.getvalue().splitlines()]

    def test_the_model_sees_the_error_and_tries_again(self):
        one = call("try_setup", app={}, accounts=ACCOUNTS, notes="n")
        passed, sent = self.talk([reply(calls=[one]), reply("I think it is done."), reply(calls=[one]), reply("Done.")],
                                 [{"ok": False, "text": "login failed", "left": 2}, {"ok": True, "text": "It passed.", "left": 1}])
        self.assertTrue(passed)
        self.assertEqual([sorted(line) for line in sent], [["accounts", "app", "notes"]] * 2 + [["summary"]])
        self.assertIn("login failed", (self.root / "run/transcript.jsonl").read_text())

    def test_a_model_that_only_reads_is_told_to_try_and_keeps_turns_for_it(self):
        one, words = call("try_setup", app={}, accounts=ACCOUNTS, notes="n"), "You have not called try_setup yet"
        reads = [reply(calls=[call("search", pattern=f"word{i}")]) for i in range(140)]

        def told():
            lines = [json.loads(line) for line in (self.root / "run/transcript.jsonl").read_text().splitlines()]
            return [m["content"].split(".")[0] for line in lines if (m := line.get("message") or {}).get("role") == "user" and words in m["content"]]
        passed, _ = self.talk([*reads[:40], reply(calls=[one]), *reads[40:80], reply(calls=[one]), reply("Done.")], [{"ok": False, "text": "no", "left": 2}, {"ok": True, "text": "It passed.", "left": 1}])
        self.assertEqual((passed, told()), (True, ["You have used 37 of 130 turns"]))
        __import__("shutil").rmtree(self.root / "run")
        (self.root / "cost.jsonl").unlink()
        passed, sent = self.talk(reads, [])
        self.assertEqual((passed, told(), sent[-1]["summary"]["stopped"]), (False, [f"You have used {turn} of 130 turns" for turn in (37, 52, 72)], "turn limit"))

    def test_what_already_passed_counts_whatever_comes_after(self):
        one, kept = call("try_setup", app={}, accounts=ACCOUNTS, notes="n"), {"ok": False, "kept": True, "text": "It passed. One thing is missing.", "left": 1}
        for replies, answers, reason in (([call("give_up", reason="It needs HTTPS.")], [], "It needs HTTPS."), ([one], [{"ok": False, "text": "no", "left": 0}], None), ([one], [{"ok": True, "text": "It passed.", "left": 0}], None)):
            with self.subTest(reason=reason, answers=answers):
                passed, sent = self.talk([reply(calls=[one]), reply("Done."), *(reply(calls=[item]) for item in replies), reply("Done.")], [kept, *answers])
                self.assertTrue(passed)
                self.assertEqual((sent[-1]["summary"]["result"], sent[-1]["summary"].get("left_out")), ("passed", reason))
                self.assertIn("Connect the sign-in service and call try_setup", (self.root / "run/transcript.jsonl").read_text())
                __import__("shutil").rmtree(self.root / "run")
                (self.root / "cost.jsonl").unlink()

    def test_giving_up_is_not_a_pass(self):
        passed, sent = self.talk([reply(calls=[call("give_up", reason="It needs PostgreSQL.")]), reply("Stopped.")], [])
        self.assertFalse(passed)
        self.assertEqual(sent[-1]["summary"]["result"], "gave up: It needs PostgreSQL.")


if __name__ == "__main__":
    unittest.main()
