# AGENTS.md

Collection of authentication/authorization skills (OIDC, OAuth2, JWT, RBAC/ABAC) for AI coding agents, distributed as one package: Claude Code plugin + marketplace, `npx skills`, or `scripts/install.sh`. Agent-neutral: Claude Code, Codex, Cursor and GitHub Copilot are supported equally; do not favour one in docs.

## Layout

- `skills/<name>/SKILL.md` is the only place skill content lives (optional `references/`, `scripts/` inside the skill folder). Never duplicate skills per agent.
- `.claude-plugin/plugin.json` and `marketplace.json` are packaging. Edit only `version` (keep both equal) unless packaging changes.
- `scripts/validate.sh` validates skills and manifests; `scripts/build-docs.py` builds the Pages site into `_site/` (ignored); `scripts/install.sh` (Linux, macOS) and `scripts/install.ps1` (Windows) link skills into agent dirs.
- `skills/auth-policy/` owns the policy all skills follow: default, schema (parameters, scopes, stricter direction) and `policy.py`.
- `docs/` holds the site templates and CSS, and `docs/skills/<name>.html` one page per skill. The skill table and the policy parameter tables are generated.
- `tests/` holds the unit tests; `.github/workflows/test.yml` runs them.
- `llms.txt` holds the agent-readable install instructions behind the "paste into your agent" prompt (README and site). Keep it in sync with the install scripts and agent directory table; its URL is on `main`, so do not rename it.
- `README.adoc` is the human documentation (installation, adding a skill).

## Adding or changing a skill

1. `skills/<kebab-name>/SKILL.md` with frontmatter `name` (== folder name, kebab-case, <= 64 chars), `description` (<= 1024 chars; say what it does and when to use it) and `metadata.version` (semver, start at `1.0.0`).
2. Keep the body concise; move long material to `references/`.
3. Add a `## Policy` section with `Policy scope:` (see README.adoc, Adding a skill). Refer to policy parameters instead of hard-coding numbers they cover.
4. Create/update the docs page `docs/skills/<name>.html`.
5. Run `scripts/validate.sh` and `python3 -m unittest discover -s tests -v` (both must pass).
6. Add/update the row in the README.adoc skill table.
7. Bump the skill's `metadata.version` and the collection `version` in both manifests (semver, see Rules).

## Rules

- No secrets, tokens, or real tenant/customer data in examples; use placeholders (`example.com`, `CLIENT_ID`).
- Skills must be security-correct by default (PKCE, validate `iss`/`aud`/`exp`/`nonce`, no `alg: none`, no implicit flow).
- Every skill follows the shared policy (`skills/auth-policy/`) and checks only the entries in its scope. New parameters need a description, scopes and a default in the schema and default policy. A changed default value is a major change of `auth-policy`.
- Every skill has a page at `docs/skills/<name>.html`, written for people; create or update it whenever the skill changes. Do not copy the skill's instructions into it.
- Every test must also run in GitHub Actions. Put unit tests in `tests/test_*.py`, where `.github/workflows/test.yml` discovers them; add any other kind of test to that workflow in the same change.
- README is AsciiDoc; keep install wording identical to the site (`docs/index.template.html`) when changing either.
- Commits: conventional commits with a gitmoji prefix (`✨ feat(skills): ...`, `📝 docs: ...`, `🐛 fix: ...`, `🔧 chore: ...`). Do not push unless asked.
- Keep dependencies minimal and the repo self-contained: scripts use only bash and the Python standard library (plus PowerShell for `install.ps1`), the docs site has no framework or external assets (no CDNs, fonts, or npm build), and skills must not require extra tooling. Justify any new dependency in the PR.
- Always use the newest released version of every dependency, including GitHub Actions and language runtimes. Look up the current version instead of relying on memory, and check for newer versions of existing dependencies when you touch them. Deviate only if the user tells you to.
- Everything must run on macOS, Windows and Linux: no OS-specific paths or commands in skills, scripts or docs, use portable tooling (Python standard library with `pathlib`), and document Windows equivalents of install commands. Git Bash may be assumed for contributor tooling (`validate.sh`); user-facing install must also work without it (`scripts/install.ps1`, keep it in sync with `install.sh`).
- Versioning follows [Semantic Versioning](https://semver.org). Every skill has `metadata.version` in its frontmatter: patch = wording/typo fixes, minor = new guidance or sections that stay compatible, major = changed or removed guidance that alters agent behaviour. The collection version (`plugin.json` and `marketplace.json`, equal) bumps by the highest change in the release: a new skill is at least minor, a major skill change is major. `scripts/validate.sh` enforces semver format.
- License: EUPL-1.2; do not add files with incompatible licenses.
