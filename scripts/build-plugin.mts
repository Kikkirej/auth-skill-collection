/** Stage the plugin for Claude Desktop and Cowork in _dist/auth-skills/. The release workflow packs this folder as a ZIP. */
import { cpSync, existsSync, mkdirSync, readdirSync, realpathSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

/**
 * The only list of skills that are not in the ZIP, with the reason users read on the install page.
 * Add a skill only if its main task cannot work in a cloud sandbox (see AGENTS.md, Rules).
 */
export const NOT_IN_PLUGIN_ZIP: Record<string, string> = {
  "auth-keycloak-external-check": "It connects to your Keycloak server, which the sandbox cannot reach by default.",
  "auth-oidc-external-check": "It connects to your OpenID Connect provider, which the sandbox cannot reach by default.",
};

function build(): void {
  const root = dirname(dirname(fileURLToPath(import.meta.url)));
  const out = join(root, "_dist", "auth-skills");
  const skills = readdirSync(join(root, "skills")).filter((name) => existsSync(join(root, "skills", name, "SKILL.md")));
  const unknown = Object.keys(NOT_IN_PLUGIN_ZIP).filter((name) => !skills.includes(name));
  if (unknown.length) throw new Error(`NOT_IN_PLUGIN_ZIP names unknown skills: ${unknown.join(", ")}`);

  rmSync(out, { recursive: true, force: true });
  mkdirSync(join(out, ".claude-plugin"), { recursive: true });
  for (const file of [join(".claude-plugin", "plugin.json"), "LICENSE"]) cpSync(join(root, file), join(out, file));
  const included = skills.filter((name) => !(name in NOT_IN_PLUGIN_ZIP));
  for (const name of included) cpSync(join(root, "skills", name), join(out, "skills", name), { recursive: true });
  console.log(`staged ${out} with ${included.length} of ${skills.length} skill(s)`);
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) build();
