/**
 * Load a shared policy from a web server or a git repository.
 *
 *   https://HOST/PATH              plain http:// only for this computer
 *   git+REMOTE[#[REF][:PATH]]      REMOTE is https://, ssh://, file:// or user@host:path
 *
 * Errors never contain the query of an address, because it may hold a token.
 */
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const TIMEOUT = 60_000;
const MAX_BYTES = 1024 * 1024;
const MAX_REDIRECTS = 5;
const LOOPBACK = ["localhost", "127.0.0.1", "[::1]"];
const SCP_STYLE = /^[\w.-]+@[\w.-]+:[^\s:]+$/;
/** Set inside git hooks, for example; they would point git to the wrong repository. */
const GIT_LOCATION = ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_COMMON_DIR", "GIT_NAMESPACE"];

/** `label` names the source in output and reports. */
export type Remote = { label: string; content: Uint8Array };
export type GitAddress = { remote: string; ref: string; path: string };

export const isRemote = (text: string) =>
  /^(git\+|[a-z][a-z0-9+.-]*:\/\/)/i.test(text) || SCP_STYLE.test(text);

function parseUrl(text: string): URL {
  if (!URL.canParse(text)) throw new Error("the address is not a valid URL");
  return new URL(text);
}

function checkHttp(url: URL): void {
  if (url.username || url.password) throw new Error("the address must not contain credentials; use a git remote for private policies");
  if (url.protocol !== "https:" && !(url.protocol === "http:" && LOOPBACK.includes(url.hostname))) {
    throw new Error(`${url.protocol}// is not supported; use https:// or git+`);
  }
}

const httpLabel = (url: URL) => url.origin + url.pathname + (url.search ? "?..." : "");

async function loadHttp(address: string): Promise<Remote> {
  const first = parseUrl(address);
  checkHttp(first);
  const signal = AbortSignal.timeout(TIMEOUT);
  let url = first;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    let response: Response;
    try {
      response = await fetch(url, { redirect: "manual", signal, headers: { accept: "application/json, */*" } });
    } catch (error) {
      const { message, cause } = error as Error;
      throw new Error(`${httpLabel(url)}: ${cause instanceof Error && cause.message ? cause.message : message}`);
    }
    const location = response.headers.get("location");
    if (response.status >= 300 && response.status < 400 && location) {
      await response.body?.cancel();
      if (!URL.canParse(location, url)) throw new Error(`${httpLabel(url)}: redirect to an invalid address`);
      url = new URL(location, url);
      checkHttp(url); // a redirect must not leave HTTPS
      continue;
    }
    if (response.status !== 200) {
      await response.body?.cancel();
      throw new Error(`${httpLabel(url)}: HTTP status ${response.status}`);
    }
    const chunks: Uint8Array[] = [];
    let size = 0;
    for await (const chunk of response.body ?? []) {
      size += chunk.length;
      if (size > MAX_BYTES) throw new Error(`${httpLabel(url)}: larger than 1 MiB`);
      chunks.push(chunk);
    }
    return { label: httpLabel(first), content: Buffer.concat(chunks) };
  }
  throw new Error("too many redirects");
}

export function parseGit(address: string): GitAddress {
  const text = address.slice("git+".length);
  const hash = text.indexOf("#");
  const remote = hash < 0 ? text : text.slice(0, hash);
  const fragment = hash < 0 ? "" : text.slice(hash + 1);
  const colon = fragment.indexOf(":");
  const ref = (colon < 0 ? fragment : fragment.slice(0, colon)) || "HEAD";
  const path = (colon < 0 ? "" : fragment.slice(colon + 1)) || "auth-policy.json";

  if (!SCP_STYLE.test(remote) || remote.startsWith("-")) {
    const url = parseUrl(remote);
    if (!["https:", "ssh:", "file:"].includes(url.protocol)) {
      throw new Error(`git+${url.protocol}// is not supported; use https, ssh or user@host:path`);
    }
    if (url.password || (url.username && url.protocol !== "ssh:")) {
      throw new Error("the address must not contain credentials; git uses your own credential helper or SSH key");
    }
    if (url.search) throw new Error("a git address cannot have a query; write the version and path as #REF:PATH");
  }
  // Letters, digits and ._/@- cannot form an option or a refspec.
  if (!/^[A-Za-z0-9_][\w./@-]*$/.test(ref)) throw new Error("the git ref must be a branch, a tag or a full commit hash");
  if (/[\\\0\r\n]/.test(path) || path.split("/").some((part) => ["", ".", ".."].includes(part))) {
    throw new Error("the path in the git repository must be relative to its root, with forward slashes and without '..'");
  }
  return { remote, ref, path };
}

function loadGit(address: string): Remote {
  const { remote, ref, path } = parseGit(address);
  const folder = mkdtempSync(join(tmpdir(), "auth-policy-git-"));
  try {
    const env: NodeJS.ProcessEnv = { ...process.env, GIT_TERMINAL_PROMPT: "0", GIT_ALLOW_PROTOCOL: "https:ssh:file" };
    for (const name of GIT_LOCATION) delete env[name];
    const git = (...args: string[]): Buffer => {
      // Without a shell, and away from the project, so that its git settings do not apply.
      const { status, signal, stdout, stderr, error } = spawnSync("git", args, {
        cwd: folder, env, timeout: TIMEOUT, maxBuffer: MAX_BYTES, windowsHide: true, stdio: ["ignore", "pipe", "pipe"],
      });
      const code = (error as NodeJS.ErrnoException | undefined)?.code;
      if (code === "ENOENT") throw new Error("git is not installed, but this address needs it; see https://git-scm.com");
      if (code === "ETIMEDOUT") throw new Error("git did not answer within 60 seconds");
      if (code === "ENOBUFS") throw new Error("larger than 1 MiB");
      if (error) throw error;
      if (status !== 0) throw new Error(stderr.toString().trim() || (signal ? `git was stopped by ${signal}` : `git ended with status ${status}`));
      return stdout;
    };
    // The temporary repository must use the same hash algorithm as the remote one.
    const sha256 = /^[0-9a-f]{64}\s/m.test(git("ls-remote", "--quiet", "--", remote, "HEAD", ref).toString());
    git("init", "--quiet", "--bare", "--template=", ...(sha256 ? ["--object-format=sha256"] : []), ".");
    git("fetch", "--quiet", "--depth=1", "--no-tags", "--", remote, ref);
    const commit = git("rev-parse", "--verify", "FETCH_HEAD^{commit}").toString().trim();
    const content = git("cat-file", "blob", `${commit}:${path}`);
    return { label: `git+${remote}#${ref}:${path} (commit ${commit})`, content };
  } finally {
    try {
      rmSync(folder, { recursive: true, force: true, maxRetries: 3 });
    } catch {
      // Windows may still lock the files. A leftover temporary folder must not hide the policy or the real error.
    }
  }
}

/** Nothing is cached: every run uses the current content, or fails. */
export async function loadRemote(address: string): Promise<Remote> {
  if (/^git\+/i.test(address)) return loadGit(address);
  if (SCP_STYLE.test(address)) throw new Error("start a git remote with git+, for example git+git@git.example.com:team/policies.git");
  return loadHttp(address);
}
