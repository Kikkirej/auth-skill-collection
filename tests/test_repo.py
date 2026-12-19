"""Tests for the scripts in scripts/: validation, docs build and installation."""
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
WINDOWS = sys.platform == "win32"
SKILLS = sorted(p.name for p in (ROOT / "skills").iterdir() if p.is_dir())


def run(*command, **kwargs):
    return subprocess.run([str(c) for c in command], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          encoding="utf-8", errors="replace", **kwargs)


class CopyTest(unittest.TestCase):
    """Runs against a copy, so tests can break it and never touch the working tree."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.temp = pathlib.Path(temp.name).resolve()
        self.copy = self.temp / "copy"
        shutil.copytree(ROOT, self.copy, ignore=shutil.ignore_patterns(".git", "_site", "__pycache__"))


@unittest.skipIf(WINDOWS, "bash may be WSL here; the workflow runs validate.sh directly")
class ValidateTest(CopyTest):
    def validate(self):
        result = run("bash", self.copy / "scripts" / "validate.sh")
        return result.returncode, result.stdout

    def test_repository_is_valid(self):
        self.assertEqual(self.validate()[0], 0, self.validate()[1])

    def test_policy_section(self):
        skill = self.copy / "skills" / "oidc-basics" / "SKILL.md"
        original = skill.read_text(encoding="utf-8")
        line = "Policy scope: client"
        for old, new, message in (
            ("## Policy\n", "## Other\n", "missing '## Policy' section"),
            (line, "Policy scope: everything", "'Policy scope:' must list"),
            (line, "", "'Policy scope:' must list"),
            (line, line + "\nPolicy keys: tokens.nope", "unknown policy key 'tokens.nope'"),
            (line, line + "\nPolicy keys: password", "outside the scope"),
        ):
            with self.subTest(message=message, new=new):
                self.assertIn(old, original)
                skill.write_text(original.replace(old, new), encoding="utf-8")
                code, output = self.validate()
                self.assertEqual(code, 1)
                self.assertIn(message, output)

    def test_docs_pages(self):
        pages = self.copy / "docs" / "skills"
        (pages / "oidc-basics.html").rename(pages / "unknown.html")
        code, output = self.validate()
        self.assertEqual(code, 1)
        self.assertIn("missing docs page", output)
        self.assertIn("no skill with this name", output)


class DocsTest(CopyTest):
    def test_build(self):
        result = run(sys.executable, self.copy / "scripts" / "build-docs.py")
        self.assertEqual(result.returncode, 0, result.stdout)
        site = self.copy / "_site"
        index = (site / "index.html").read_text(encoding="utf-8")
        for name in SKILLS:
            self.assertIn(f'href="skills/{name}.html"', index)
            self.assertNotIn("<!--", (site / "skills" / f"{name}.html").read_text(encoding="utf-8"))
        page = (site / "skills" / "auth-policy.html").read_text(encoding="utf-8")
        self.assertIn("<code>accessTokenMaxLifetime</code></td><td><code>PT10M</code>", page)


class InstallTest(CopyTest):
    def install(self, *options, uninstall=False):
        if WINDOWS:
            names = {"--target": "-Target", "--agent": "-Agent"}
            command = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                       self.copy / "scripts" / "install.ps1", *(names.get(o, o) for o in options)]
            command += ["-Uninstall"] if uninstall else []
        else:
            command = ["bash", self.copy / "scripts" / "install.sh", *options]
            command += ["--uninstall"] if uninstall else []
        result = run(*command, env={**os.environ, "HOME": str(self.temp)})
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_install_and_uninstall(self):
        target = self.temp / "agent" / "skills"
        own = target / "own-skill"
        own.mkdir(parents=True)
        for _ in range(2):  # installing again must work
            self.install("--target", target)
        for name in SKILLS:
            self.assertTrue((target / name / "SKILL.md").is_file())
        default = os.path.join(str(target), "oidc-basics", "..", "auth-policy", "references", "default-policy.json")
        self.assertTrue(os.path.isfile(default))
        self.install("--target", target, uninstall=True)
        self.assertEqual([p.name for p in target.iterdir()], ["own-skill"])
        self.assertTrue((self.copy / "skills" / "oidc-basics" / "SKILL.md").is_file())

    @unittest.skipIf(WINDOWS, "PowerShell takes $HOME from the user profile, which a test must not touch")
    def test_agent_folder(self):
        self.install("--agent", "codex")
        self.assertTrue((self.temp / ".agents" / "skills" / "auth-policy" / "SKILL.md").is_file())


if __name__ == "__main__":
    unittest.main()
