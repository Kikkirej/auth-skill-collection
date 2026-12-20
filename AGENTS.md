# AGENTS.md

Collection of authentication/authorization skills (OIDC, OAuth2, JWT, RBAC/ABAC) for AI coding agents, distributed as one package: Claude Code plugin + marketplace, `npx skills`, `scripts/install.sh`, or a plugin ZIP for Claude Desktop and Cowork. Agent-neutral: Claude Code, Codex, Grok Build (fka Cursor) and GitHub Copilot are supported equally; do not favour one in docs.

## Layout

- `skills/<name>/SKILL.md` is the only place skill content lives (optional `references/`, `scripts/` inside the skill folder). Never duplicate skills per agent.
- `.claude-plugin/plugin.json` and `marketplace.json` are packaging. Edit only `version` (keep both equal) unless packaging changes.
- `scripts/validate.mts` validates skills and manifests; `scripts/build-docs.mts` builds the Pages site into `_site/` (ignored); `scripts/install.sh` (Linux, macOS) and `scripts/install.ps1` (Windows) link skills into agent dirs.
- `scripts/build-plugin.mts` stages the plugin for Claude Desktop and Cowork in `_dist/` (ignored) and holds `NOT_IN_PLUGIN_ZIP`, the list of skills left out. `.github/workflows/release.yml` packs it as `auth-skills.zip` and publishes it in a GitHub release when a version tag is pushed. Releases are immutable, so never create one by hand or upload files after publishing.
- `skills/auth-policy/` owns the policy all skills follow: default, schema (parameters, scopes, stricter direction) and the helper `scripts/policy.mts`, with `scripts/remote.mts` for shared policies from a web server or git repository.
- `docs/` holds the site templates (`index`, `install` for the desktop apps and the git clone, `skill`), CSS and `site.js`, and `docs/skills/<name>.html` one page per skill. The skill list, policy demo, area table and parameter tables are generated.
- `tests/` holds the unit tests; `.github/workflows/test.yml` runs them.
- `package.json` states the required Node.js and Bun versions and script shortcuts. It has no packages.
- `llms.txt` holds the agent-readable install instructions behind the "paste into your agent" prompt (README and site). Keep it in sync with the install scripts and agent directory table; its URL is on `main`, so do not rename it.
- `README.adoc` is the human documentation (installation, adding a skill).

## Adding or changing a skill

1. `skills/auth-<name>/SKILL.md` with frontmatter `name` (== folder name, starts with `auth-`, kebab-case, <= 64 chars), `description` (<= 1024 chars; say what it does and when to use it) and `metadata.version` (semver, start at `1.0.0`).
2. Keep the body concise; move long material to `references/`.
3. Add a `## Policy` section with `Policy scope:` (see README.adoc, Adding a skill). Refer to policy parameters instead of hard-coding numbers they cover.
4. Create/update the docs page `docs/skills/<name>.html`.
5. Decide whether the skill works in Claude Desktop and Cowork (see Rules). New skills are added to the ZIP automatically; do nothing if it works. Name a partial limit under Limitations in `docs/install.template.html` and README.adoc.
6. Run `node scripts/validate.mts` and `node --test "tests/*.test.mts"` (both must pass; with Bun: `bun scripts/validate.mts` and `bun test`).
7. Add/update the row in the README.adoc skill table.
8. Bump the skill's `metadata.version` and the collection `version` in both manifests (semver, see Rules).

## Rules

- Every skill name starts with `auth-` (for example `auth-oidc-basics`), so that users find all skills of the collection together. `scripts/validate.mts` enforces this. Renaming a published skill is a major change.
- No secrets, tokens, or real tenant/customer data in examples; use placeholders (`example.com`, `CLIENT_ID`).
- Skills must be security-correct by default (PKCE, validate `iss`/`aud`/`exp`/`nonce`, no `alg: none`, no implicit flow).
- Every skill follows the shared policy (`skills/auth-policy/`) and checks only the entries in its scope. New parameters need a description, scopes and a default in the schema and default policy. A changed default value is a major change of `auth-policy`.
- Every skill that reviews or checks something always writes a report file, following its `references/report-template.md`, also if the result is incomplete or clean.
- Policy settings for a single product go into a section and scope of their own (`keycloak`), listed in `PRODUCT_SCOPES` in `policy.mts`. Only skills for this product use the scope, and a policy for other projects never mentions it.
- Every skill has a page at `docs/skills/<name>.html`, written for people; create or update it whenever the skill changes. Do not copy the skill's instructions into it. The start page lists only its summary and first example prompt, grouped by the end of the skill name (`KINDS` in `build-docs.mts`), so that it stays short with many skills.
- Every skill that works in Claude Desktop and Cowork must be in the plugin ZIP:
  - A skill works there if its main task can be done in a cloud sandbox, with only the files the user provides: no open network access, no local server and no software on the user's computer.
  - If only a part does not work, such as a helper script or a live request, the skill stays in the ZIP and needs a fallback for that part.
  - Only if the main task cannot work, add the skill to `NOT_IN_PLUGIN_ZIP` with a reason written for users; the install page shows it. Never leave a skill out without a reason, or only because it works better in a coding agent.
  - Check this again whenever a skill changes, and remove its entry once it works.
  - Never write a second list or a fixed number of included or left-out skills. The ZIP, the install page and the tests read this one.
- Docs for the desktop apps always name the limitations and recommend coding agents as the better fit, without favouring one agent.
- Every test must also run in GitHub Actions. Write unit tests with `node:test` in `tests/*.test.mts`, where `.github/workflows/test.yml` discovers them; add any other kind of test to that workflow in the same change.
- README is AsciiDoc; keep install wording identical to the site (`docs/index.template.html`, `docs/install.template.html`) when changing either.
- Commits: conventional commits with a gitmoji prefix (`✨ feat(skills): ...`, `📝 docs: ...`, `🐛 fix: ...`, `🔧 chore: ...`). Do not push unless asked.
- Everything that runs on the computer where the skills are used (scripts inside `skills/`) is written in TypeScript, not Python. It must run directly with Node.js 22.18+ and with Bun, without a build step or packages. This does not apply to the docs site and its build, which may use other languages, tools and packages. For these scripts:
  - Import only `node:` modules and own files, never `Bun.*` or `bun:` modules. Import own files with their `.mts` extension.
  - Use the `.mts` extension, so a `package.json` in the user's project cannot change how a skill's script is loaded.
  - Use only type syntax that can be erased: no `enum`, `namespace` or constructor parameter properties; use `import type` (or `type` in the import list) for types.
- Keep dependencies on the user's computer minimal: the only runtime dependency is Node.js or Bun, there are no npm packages, and only the install scripts use bash (`install.sh`) and PowerShell (`install.ps1`), so that installing needs no runtime. The policy helper calls git only if a shared policy is in a git repository, so that private policies work with the user's own sign-in. Skills must stay usable without Node.js or Bun (their scripts are optional helpers). A missing or too old runtime must lead to a clear warning with install links, never a silent skip: in both install scripts, and in the instructions of every skill that has a script. Justify any new dependency in the PR.
- Always use the newest released version of every dependency, including GitHub Actions and language runtimes. Look up the current version instead of relying on memory, and check for newer versions of existing dependencies when you touch them. Deviate only if the user tells you to.
- Everything must run on macOS, Windows and Linux: no OS-specific paths or commands in skills, scripts or docs, use portable tooling (`node:path` and `node:fs`, no shell commands), and document Windows equivalents of install commands. Nothing that runs on the user's computer may need Python, or Git Bash on Windows; keep `scripts/install.ps1` in sync with `install.sh`.
- Versioning follows [Semantic Versioning](https://semver.org). Every skill has `metadata.version` in its frontmatter: patch = wording/typo fixes, minor = new guidance or sections that stay compatible, major = changed or removed guidance that alters agent behaviour. The collection version (`plugin.json` and `marketplace.json`, equal) bumps by the highest change in the release: a new skill is at least minor, a major skill change is major. `scripts/validate.mts` enforces semver format.
- License: EUPL-1.2; do not add files with incompatible licenses.
