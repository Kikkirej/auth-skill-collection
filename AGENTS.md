# AGENTS.md

Collection of authentication/authorization skills (OIDC, OAuth2, JWT, RBAC/ABAC) for AI coding agents, distributed as one package: Claude Code plugin + marketplace, `npx skills`, or `scripts/install.sh`. Agent-neutral: Claude Code, Codex, Cursor and GitHub Copilot are supported equally; do not favour one in docs.

## Layout

- `skills/<name>/SKILL.md` is the only place skill content lives (optional `references/`, `scripts/` inside the skill folder). Never duplicate skills per agent.
- `.claude-plugin/plugin.json` and `marketplace.json` are packaging. Edit only `version` (keep both equal) unless packaging changes.
- `scripts/validate.sh` validates skills and manifests; `scripts/build-docs.py` builds the Pages site into `_site/` (ignored); `scripts/install.sh` symlinks skills into agent dirs.
- `docs/` holds the site template and CSS. The skill table on the site is generated.
- `README.adoc` is the human documentation (installation, adding a skill).

## Adding or changing a skill

1. `skills/<kebab-name>/SKILL.md` with frontmatter `name` (== folder name, kebab-case, <= 64 chars) and `description` (<= 1024 chars; say what it does and when to use it).
2. Keep the body concise; move long material to `references/`.
3. Run `scripts/validate.sh` (must pass).
4. Add/update the row in the README.adoc skill table.
5. Bump `version` in both manifests when skills change.

## Rules

- No secrets, tokens, or real tenant/customer data in examples; use placeholders (`example.com`, `CLIENT_ID`).
- Skills must be security-correct by default (PKCE, validate `iss`/`aud`/`exp`/`nonce`, no `alg: none`, no implicit flow).
- README is AsciiDoc; keep install wording identical to the site (`docs/index.template.html`) when changing either.
- Commits: conventional commits (`feat(skills): ...`, `docs: ...`). Do not push unless asked.
- License: EUPL-1.2; do not add files with incompatible licenses.
