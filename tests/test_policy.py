"""Tests for skills/auth-policy/scripts/policy.py."""
import contextlib
import datetime
import io
import json
import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "skills" / "auth-policy" / "scripts"))
import policy  # noqa: E402

TODAY = datetime.date(2027, 1, 15)


class PolicyTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = pathlib.Path(temp.name).resolve()
        self.home, self.repo = base / "home", base / "repo"
        self.home.mkdir()
        (self.repo / ".git").mkdir(parents=True)
        self.env = {}

    def write(self, path, data, version=True):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"schemaVersion": 1, **data} if version else data), encoding="utf-8")
        return path

    def project(self, data):
        return self.write(self.repo / "auth-policy.json", data)

    def layers(self, cwd=None, project=None):
        return policy.load_layers(cwd or self.repo, project, self.env, self.home)

    def run_policy(self, scopes=(), keys=(), **kwargs):
        return policy.evaluate(self.layers(**kwargs), scopes, keys, TODAY)

    # Definition and merging

    def test_shipped_definition_is_valid(self):
        self.assertEqual(policy.check_definition(), [])

    def test_default_only(self):
        values, sources, errors, warnings, _ = self.run_policy()
        self.assertEqual(values["password.minLength"], 15)
        self.assertEqual(set(sources.values()), {"default"})
        self.assertEqual((errors, warnings), ([], []))

    def test_partial_override_keeps_other_values(self):
        self.project({"tokens": {"accessTokenMaxLifetime": "PT5M"}, "password": {"argon2id": {"iterations": 3}}})
        values, sources, errors, warnings, _ = self.run_policy()
        self.assertEqual(values["tokens.accessTokenMaxLifetime"], "PT5M")
        self.assertEqual(sources["tokens.accessTokenMaxLifetime"], "project")
        self.assertEqual(values["tokens.idTokenMaxLifetime"], "PT10M")
        self.assertEqual((values["password.argon2id.iterations"], values["password.argon2id.memoryKiB"]), (3, 19456))
        self.assertEqual((errors, warnings), ([], []))

    def test_array_replaces(self):
        self.project({"keys": {"allowedSigningAlgorithms": ["ES256"]}})
        self.assertEqual(self.run_policy()[0]["keys.allowedSigningAlgorithms"], ["ES256"])

    # Errors and the fixed floor

    def assert_error(self, data, text, **kwargs):
        self.project(data)
        errors = self.run_policy(**kwargs)[2]
        self.assertTrue(any(text in e for e in errors), errors)

    def test_rejected_values(self):
        for data, text in (
            ({"oauth": {"allowedGrants": ["implicit"]}}, "not allowed"),
            ({"keys": {"allowedSigningAlgorithms": ["ES256", "none"]}}, "not allowed"),
            ({"password": {"minLength": 7}}, "fixed minimum"),
            ({"password": {"minLength": True}}, "expected integer"),
            ({"password": {"hashAlgorithms": ["md5"]}}, "not allowed"),
            ({"tokens": {"maxClockSkew": "P1D"}}, "fixed limit"),
            ({"tokens": {"accessTokenMaxLifetime": "5 minutes"}}, "wrong format"),
            ({"tokens": {"accessTokenMaxLifetime": None}}, "expected string"),
            ({"tokens": {"lifetime": "PT5M"}}, "unknown parameter"),
            ({"token": {}}, "unknown section"),
            ({"tokens": "short"}, "expected object"),
            ({"session": {"idleTimeout": "P2D"}}, "must not exceed"),
            ({"session": {"idleTimeout": None}}, "must not exceed"),
            ({"session": {"cookieSecure": False}}, "cookieHostPrefix"),
            ({"exceptions": [{"path": "password.minLength"}]}, "missing 'reason'"),
            ({"exceptions": [{"path": "password.nope", "reason": "x"}]}, "unknown parameter"),
            ({"exceptions": [{"path": ["a"], "reason": "x"}]}, "expected string"),
            ({"exceptions": [{"path": "password.minLength", "reason": "x", "expires": "2027-02-30"}]}, "not a date"),
        ):
            with self.subTest(data=data):
                self.assert_error(data, text)

    def test_unreadable_files(self):
        path = self.repo / "auth-policy.json"
        for text in ("{", "[]", "{}", '{"schemaVersion": 2}', '{"schemaVersion": 1, "a": 1, "a": 2}'):
            with self.subTest(text=text):
                path.write_text(text, encoding="utf-8")
                with self.assertRaises(policy.PolicyError):
                    self.layers()

    def test_byte_order_mark_is_accepted(self):
        (self.repo / "auth-policy.json").write_text('{"schemaVersion": 1}', encoding="utf-8-sig")
        self.assertEqual(len(self.layers()), 2)

    # Weaker values and exceptions

    def test_weaker_and_stricter(self):
        schema = policy.parameters(policy.read_json(policy.REFERENCES / "policy.schema.json"))
        for path, strict, weak in (
            ("tokens.accessTokenMaxLifetime", "PT600S", "PT11M"),
            ("password.minLength", 16, 12),
            ("session.maxConcurrentSessions", 3, None),
            ("oauth.allowedGrants", ["authorization_code"], ["authorization_code", "password"]),
            ("audit.events", ["login_failure", "logout"], ["logout"]),
            ("tokens.senderConstrained", "required", "off"),
            ("session.cookieSecure", True, False),
            ("oauth.allowHttpLoopbackRedirect", False, True),
        ):
            with self.subTest(path=path):
                self.assertTrue(policy.weaker(weak, strict, schema[path]))
                self.assertFalse(policy.weaker(strict, weak, schema[path]))
                self.assertFalse(policy.weaker(strict, strict, schema[path]))
        lockout = schema["loginProtection.lockoutMode"]
        self.assertFalse(policy.weaker("temporary_lock", "progressive_delay", lockout))
        self.assertFalse(policy.weaker("P1D", "P365D", schema["audit.retention"]))

    def test_exceptions(self):
        def result(*entries):
            self.project({"password": {"minLength": 12}, "exceptions": list(entries)})
            values, _, errors, warnings, accepted = self.run_policy()
            self.assertEqual((values["password.minLength"], errors), (12, []))
            return warnings, accepted

        entry = {"path": "password.minLength", "reason": "Legacy directory"}
        warnings, accepted = result()
        self.assertIn("no exception recorded", warnings[0])
        self.assertEqual(result(entry)[0], [])
        warnings, accepted = result({**entry, "expires": "2027-01-15"})  # last valid day
        self.assertEqual((warnings, len(accepted)), ([], 1))
        warnings, accepted = result({**entry, "expires": "2027-01-14"})
        self.assertIn("exception expired", warnings[0])
        self.assertEqual(accepted, [])

    # Scopes

    def test_scope_ignores_other_entries(self):
        self.project({"password": {"minLength": 1}, "tokens": {"accessTokenMaxLifetime": "PT1H"},
                      "exceptions": [{"path": "password.minLength"}]})
        values, _, errors, warnings, _ = self.run_policy(scopes=["client"])
        self.assertFalse(any(p.startswith("password.") for p in values))
        self.assertEqual(errors, [])
        self.assertEqual(len(warnings), 1)
        self.assertIn("accessTokenMaxLifetime", warnings[0])
        self.assertEqual(len(self.run_policy()[2]), 2)  # the full check still finds them

    def test_scope_reports_typos_in_its_sections(self):
        self.assert_error({"tokens": {"lifetime": "PT5M"}}, "unknown parameter", scopes=["client"])

    def test_keys_narrow_the_scope(self):
        values = self.run_policy(scopes=["client"], keys=["keys", "session.idleTimeout"])[0]
        self.assertEqual(list(values), ["keys.allowedSigningAlgorithms", "keys.jwksCacheMaxAge",
                                        "keys.privateKeyStorage", "session.idleTimeout"])
        with self.assertRaises(policy.PolicyError):
            self.run_policy(keys=["nope"])

    # Finding files

    def test_nearest_project_file_wins(self):
        self.project({})
        nested = self.write(self.repo / "a" / "auth-policy.json", {})
        (self.repo / "a" / "b").mkdir()
        (self.repo / "c").mkdir()
        self.assertEqual(self.layers(cwd=self.repo / "a" / "b")[-1][1], nested)
        self.assertEqual(self.layers(cwd=self.repo / "c")[-1][1], self.repo / "auth-policy.json")

    def test_search_stops_at_repository_root(self):
        self.write(self.repo.parent / "auth-policy.json", {})
        self.assertEqual(len(self.layers()), 1)
        outside = self.repo.parent / "plain"
        outside.mkdir()
        self.assertEqual(len(self.layers(cwd=outside)), 1)

    def test_named_project_file(self):
        path = self.write(self.repo / "other.json", {})
        self.assertEqual(self.layers(project="other.json")[-1][1], path)
        with self.assertRaises(policy.PolicyError):
            self.layers(project="missing.json")

    def test_shared_precedence(self):
        home = self.write(self.home / ".auth-policy" / "auth-policy.json", {})
        self.assertEqual([(n, p) for n, p, _ in self.layers()[1:]], [("shared", home)])
        variable = self.write(self.repo.parent / "env.json", {})
        self.env["AUTH_POLICY_SHARED"] = str(variable)
        self.assertEqual(self.layers()[1][1], variable)
        extended = self.write(self.repo.parent / "company" / "auth-policy.json", {})
        self.project({"extends": "../company/auth-policy.json"})
        found = self.layers()
        self.assertEqual([n for n, _, _ in found], ["default", "shared", "project"])
        self.assertTrue(found[1][1].samefile(extended))
        self.write(self.home / "mine.json", {})
        self.project({"extends": "~/mine.json"})
        self.assertEqual(self.layers()[1][1], self.home / "mine.json")

    def test_broken_shared_policy(self):
        self.write(self.repo.parent / "chained.json", {"extends": "x.json"})
        for extends in ("../missing.json", "../chained.json", "..\\chained.json", "", 1):
            with self.subTest(extends=extends):
                self.project({"extends": extends})
                with self.assertRaises(policy.PolicyError):
                    self.layers()
        self.project({})
        self.env["AUTH_POLICY_SHARED"] = "missing.json"
        with self.assertRaises(policy.PolicyError):
            self.layers()

    def test_project_loosening_shared_policy_is_reported(self):
        self.write(self.home / ".auth-policy" / "auth-policy.json", {"tokens": {"accessTokenMaxLifetime": "PT2M"}})
        self.project({"tokens": {"accessTokenMaxLifetime": "PT5M"}})  # stricter than the default
        values, _, _, warnings, _ = self.run_policy()
        self.assertEqual(values["tokens.accessTokenMaxLifetime"], "PT5M")
        self.assertIn('weaker than "PT2M" (shared)', warnings[0])

    # Command line

    def test_exit_codes(self):
        def main(*args):
            output = io.StringIO()
            env = {"HOME": str(self.home), "USERPROFILE": str(self.home)}
            before = os.getcwd()
            os.chdir(self.repo)
            try:
                with mock.patch.dict(os.environ, env), contextlib.redirect_stdout(output), \
                        contextlib.redirect_stderr(output):
                    os.environ.pop("AUTH_POLICY_SHARED", None)
                    return policy.main(list(args)), output.getvalue()
            finally:
                os.chdir(before)

        self.project({"password": {"minLength": 12}})
        self.assertEqual(main("check")[0], 0)
        self.assertEqual(main("check", "--strict")[0], 1)
        self.assertEqual(main("check", "--strict", "--scope", "client")[0], 0)
        self.assertIn("password.minLength = 12  [project]", main("show")[1])
        self.project({"password": {"minLength": 1}})
        self.assertEqual(main("check")[0], 1)
        self.project({"extends": "missing.json"})
        self.assertEqual(main("show")[0], 1)


if __name__ == "__main__":
    unittest.main()
