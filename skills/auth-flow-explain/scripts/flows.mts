#!/usr/bin/env node
/**
 * Rebuild OpenID Connect and OAuth 2.0 flows from access logs and write them as Markdown with Mermaid sequence diagrams.
 *
 * Reads logs only: nothing is sent anywhere. Understands the common/combined log format (nginx, Apache, with an optional
 * leading virtual host), JSON lines (nginx, Traefik, Caddy, Envoy and similar) and HAR files from a browser.
 * Codes, tokens, state and other secret values are never printed; client addresses are replaced by "client-N".
 * Needs Node.js 22.18+ or Bun and nothing else.
 */
import { createHash } from "node:crypto";
import { existsSync, readFileSync, realpathSync } from "node:fs";
import { basename } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

export type Kind =
  | "discovery" | "authorize" | "par" | "start" | "login" | "callback" | "token" | "userinfo" | "jwks" | "logout"
  | "introspect" | "revoke" | "device" | "other";
export type Entry = {
  time: number; source: string; host: string; method: string; path: string; params: Record<string, string>;
  body: Record<string, string>; status: number; origin: string;
};
export type Step = { from: "B" | "A" | "I"; to: "B" | "A" | "I"; text: string };
export type Flow = {
  id: number; source: string; client: string; responseType: string; scope: string; pkce: string; redirect: string;
  appHost: string; idpHost: string; steps: Step[]; outcome: string; callbackAt?: number; tokenMatched: boolean; last: number;
};
export type Level = "ERROR" | "WARNING" | "NOTE" | "INFO";
export type Finding = { level: Level; key: string; text: string };
export type Analysis = {
  entries: Entry[]; flows: Flow[]; findings: Finding[]; counts: Map<Kind, number>; idpHosts: string[];
};

/** Never printed, whatever the log contains. Their presence is shown instead. */
const SECRET = /^(code|state|nonce|access_token|id_token|refresh_token|token|client_secret|client_assertion|password|assertion|code_verifier|code_challenge|login_hint|id_token_hint|session_state|request|request_uri|logout_token|device_code|user_code|username|sid|iss)$/i;
const SHOWN = ["client_id", "response_type", "scope", "redirect_uri", "grant_type", "code_challenge_method", "prompt", "response_mode"];

/** Log data goes to a terminal, an agent and a diagram: only harmless characters, short. */
export const clean = (value: unknown, max = 80) =>
  String(value).replace(/[^\p{L}\p{N}.:/@+_=,*~ -]+/gu, "?").replace(/\s+/g, " ").trim().slice(0, max);

/** Shortens path segments that look like identifiers, so ids never end up in a report. */
const showPath = (path: string) =>
  clean(path.split("/").map((part) => (part.length > 36 || /^[0-9a-f-]{20,}$/i.test(part) ? ":id" : part)).join("/"), 70);

// ---- reading -------------------------------------------------------------------------------------------------------

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

function parseTime(value: unknown): number {
  if (typeof value === "number") return value > 1e11 ? value : value * 1000; // seconds or milliseconds
  const text = String(value ?? "").trim();
  if (/^\d+(\.\d+)?$/.test(text)) return parseTime(Number(text));
  const common = text.match(/^(\d{1,2})\/([A-Za-z]{3})\/(\d{4}):(\d\d):(\d\d):(\d\d) ([+-])(\d\d)(\d\d)$/);
  if (common) {
    const [, d, mon, y, h, mi, s, sign, oh, om] = common;
    const utc = Date.UTC(+y, MONTHS.indexOf(mon), +d, +h, +mi, +s);
    return utc - (sign === "-" ? -1 : 1) * (+oh * 60 + +om) * 60_000;
  }
  const parsed = Date.parse(text);
  return Number.isNaN(parsed) ? NaN : parsed;
}

function toParams(text: string): Record<string, string> {
  const result: Record<string, string> = {};
  try {
    for (const [key, value] of new URLSearchParams(text)) if (!(key in result)) result[key] = value;
  } catch { /* malformed: no parameters */ }
  return result;
}

function build(fields: { time: unknown; source: string; host: string; method: string; target: string; status: unknown; body?: string; origin?: string }, fallbackHost: string): Entry | undefined {
  let { host, target } = fields;
  if (/^https?:\/\//i.test(target)) {
    try {
      const url = new URL(target);
      host = host || url.host;
      target = url.pathname + url.search;
    } catch { return undefined; }
  }
  const time = parseTime(fields.time), status = Number(fields.status);
  if (!target.startsWith("/") || Number.isNaN(time) || !Number.isInteger(status)) return undefined;
  const [path, ...rest] = target.split("#")[0].split("?");
  const query = rest.join("?");
  return {
    time, source: fields.source || "unknown", host: (host || fallbackHost).toLowerCase().replace(/:(80|443)$/, ""),
    method: fields.method.toUpperCase(), path: path || "/", params: toParams(query), body: toParams(fields.body ?? ""), status,
    origin: fields.origin ?? "",
  };
}

const COMMON = /^(?:(\S+:\d+) )?(\S+) \S+ \S+ \[([^\]]+)\] "([A-Z]+) (\S+)(?: [^"]*)?" (\d{3}) \S+(?: "([^"]*)" "[^"]*")?/;

/** Looks up a dotted path; arrays give their first value. */
function pick(object: unknown, keys: string[]): unknown {
  for (const key of keys) {
    let value: unknown = object;
    for (const part of key.split(".")) {
      if (Array.isArray(value)) value = value[0];
      value = value !== null && typeof value === "object" ? (value as Record<string, unknown>)[part] : undefined;
    }
    if (Array.isArray(value)) value = value[0];
    if (value !== undefined && value !== null && value !== "" && typeof value !== "object") return value;
  }
  return undefined;
}

function fromJson(line: Record<string, unknown>, fallbackHost: string): Entry | undefined {
  let method = String(pick(line, ["method", "request_method", "RequestMethod", "request.method", "httpRequest.requestMethod"]) ?? "");
  let target = String(pick(line, ["uri", "request_uri", "RequestPath", "request.uri", "path", "url", "httpRequest.requestUrl", "RequestURI"]) ?? "");
  const request = pick(line, ["request"]);
  if (typeof request === "string") { // nginx: "GET /path HTTP/1.1"
    const parts = request.split(" ");
    method = method || parts[0];
    target = target.startsWith("/") && target.includes("?") ? target : parts[1] ?? target;
  }
  if (!target.includes("?")) {
    const query = pick(line, ["query_string", "args", "QueryString"]);
    if (query) target += `?${query}`;
  }
  return build({
    time: pick(line, ["time", "ts", "@timestamp", "timestamp", "time_iso8601", "time_local", "StartUTC", "start_time"]),
    source: String(pick(line, ["remote_addr", "ClientHost", "client_ip", "remote_ip", "request.remote_ip", "clientIp", "src_ip", "httpRequest.remoteIp"]) ?? "").replace(/:\d+$/, "").replace(/^\[|\]$/g, ""),
    host: String(pick(line, ["host", "RequestHost", "http_host", "request.host", "server_name", "authority"]) ?? ""),
    method: method || "GET", target, status: pick(line, ["status", "DownstreamStatus", "OriginStatus", "status_code", "resp.status", "response.status", "httpRequest.status"]),
    origin: String(pick(line, ["http_referer", "referer", "request.headers.Referer", "request.headers.referer"]) ?? ""),
  }, fallbackHost);
}

function fromHar(text: string, fallbackHost: string): Entry[] {
  const har = JSON.parse(text) as { log?: { entries?: Record<string, any>[] } };
  const result: Entry[] = [];
  for (const item of har.log?.entries ?? []) {
    const header = (name: string) => item.request?.headers?.find((h: { name: string }) => h.name.toLowerCase() === name)?.value ?? "";
    const entry = build({
      time: item.startedDateTime, source: "browser", host: "", method: item.request?.method ?? "GET", target: item.request?.url ?? "",
      status: item.response?.status, body: item.request?.postData?.text, origin: header("referer"),
    }, fallbackHost);
    if (entry) result.push(entry);
  }
  return result;
}

/** Returns the entries and the number of lines that could not be read. */
export function parseLog(text: string, fallbackHost: string): { entries: Entry[]; bad: number } {
  const trimmed = text.trimStart();
  if (trimmed.startsWith("{") && /"entries"\s*:/.test(trimmed.slice(0, 20_000)) && /"log"\s*:/.test(trimmed.slice(0, 200))) {
    try { return { entries: fromHar(text, fallbackHost), bad: 0 }; } catch { /* maybe JSON lines after all */ }
  }
  const entries: Entry[] = [];
  let bad = 0;
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    let entry: Entry | undefined;
    if (line.startsWith("{")) {
      try { entry = fromJson(JSON.parse(line), fallbackHost); } catch { /* counted below */ }
    } else {
      const match = line.match(COMMON);
      if (match) {
        const [, vhost, source, time, method, target, status, referer] = match;
        entry = build({ time, source, host: vhost?.replace(/:\d+$/, "") ?? "", method, target, status, origin: referer === "-" ? "" : referer }, fallbackHost);
      }
    }
    if (entry) entries.push(entry); else bad++;
  }
  return { entries, bad };
}

// ---- classifying ---------------------------------------------------------------------------------------------------

const CALLBACK_PATH = /\/(callback|signin-oidc|login\/oauth2\/code\/[^/]+|oauth2\/callback|auth\/callback|redirect|oidc\/cb)$/i;
const LOGIN_PATH = /\/(login|authenticate|login-actions\/[^/]+|u\/[^/]+|consent|mfa|otp|webauthn|reset-credentials|first-broker-login|required-action|signin|interaction\/[^/]+)$/i;

export function classify(entry: Entry): Kind {
  const path = entry.path.replace(/\/+$/, "").toLowerCase(), { params } = entry;
  if (/\/\.well-known\/(openid-configuration|oauth-authorization-server)$/.test(path)) return "discovery";
  if (/\/(authorize|auth|authorization)$/.test(path) && (params.client_id || params.response_type)) return "authorize";
  if (/\/token$/.test(path)) return "token";
  if (/\/(par|pushed-authorization-request)$/.test(path)) return "par";
  if (/\/userinfo$/.test(path)) return "userinfo";
  if (/\/(certs|jwks|jwks\.json|keys)$/.test(path)) return "jwks";
  if (/\/introspect(ion)?$/.test(path)) return "introspect";
  if (/\/revoke$/.test(path)) return "revoke";
  if (/\/device(\/code|_authorization)?$/.test(path)) return "device";
  if (/\/(logout|end_session|endsession|signout)$/.test(path)) return "logout";
  if (/\/oauth2\/authorization\/[^/]+$/.test(path)) return "start";
  if ((params.code || params.error) && (params.state || CALLBACK_PATH.test(path))) return "callback";
  if ((params.access_token || params.id_token) && CALLBACK_PATH.test(path)) return "callback";
  if (LOGIN_PATH.test(path)) return "login";
  return "other";
}

// ---- building flows ------------------------------------------------------------------------------------------------

const hash = (value: string) => createHash("sha256").update(value).digest("hex").slice(0, 12);
const isLoopback = (uri: string) => /^http:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?(\/|$)/i.test(uri);
const hostOf = (uri: string) => { try { return new URL(uri).host.toLowerCase(); } catch { return ""; } };
const outcomeOf = (status: number) => status >= 200 && status < 400 ? "ok" : "failed";

export function analyse(entries: Entry[], options: { gap?: number } = {}): Analysis {
  const gap = (options.gap ?? 600) * 1000;
  const sorted = [...entries].sort((a, b) => a.time - b.time);
  const kinds = new Map<Entry, Kind>(sorted.map((entry) => [entry, classify(entry)]));
  const counts = new Map<Kind, number>();
  for (const kind of kinds.values()) if (kind !== "other") counts.set(kind, (counts.get(kind) ?? 0) + 1);
  const idpHosts = [...new Set(sorted.filter((e) => ["authorize", "token", "par", "discovery"].includes(kinds.get(e)!)).map((e) => e.host))];
  const isIdp = (host: string) => idpHosts.includes(host);

  const flows: Flow[] = [], findings: Finding[] = [], seen = new Map<string, Finding>();
  const note = (level: Level, key: string, text: string) => { if (!seen.has(key)) { const f = { level, key, text }; seen.set(key, f); findings.push(f); } };
  const open = new Map<string, Flow>(), starts = new Map<string, Entry>(), codes = new Map<string, number>();
  const orphans = new Map<string, { host: string; status: number; sources: Set<string>; count: number; grant: string }>();
  let tokenErrors = 0;

  for (const entry of sorted) {
    const kind = kinds.get(entry)!, { params, body } = entry;
    for (const name of ["access_token", "id_token", "refresh_token"]) {
      if (params[name] && entry.method === "GET") note("ERROR", `token-in-url@${clean(entry.host)}`, `A token (${name}) is in the URL of a request to ${clean(entry.host)}. URLs end up in logs, history and Referer headers.`);
    }
    if (body.grant_type === "password") note("ERROR", "password-grant", "A request to the token endpoint uses grant_type=password. The application collects the user's password.");
    if (kind === "start") starts.set(entry.source, entry);
    if (kind === "authorize") {
      const method = params.code_challenge_method || (params.code_challenge ? "plain" : "none");
      const client = clean(params.client_id || "unknown", 40);
      const flow: Flow = {
        id: flows.length + 1, source: entry.source, client, responseType: clean(params.response_type || (params.request_uri ? "(pushed request)" : "unknown"), 30),
        scope: clean(params.scope || "", 60), pkce: params.request_uri && !params.code_challenge ? "pushed" : method, redirect: params.redirect_uri ?? "",
        appHost: hostOf(params.redirect_uri ?? ""), idpHost: entry.host, steps: [], outcome: "no callback in the logs", tokenMatched: false, last: entry.time,
      };
      const start = starts.get(entry.source);
      if (start && entry.time - start.time < 60_000) {
        flow.appHost ||= start.host;
        flow.steps.push({ from: "B", to: "A", text: `${start.method} ${showPath(start.path)} (user starts the login) → ${start.status}` });
      }
      const detail = [`response_type=${flow.responseType}`, `client_id=${client}`, flow.pkce === "pushed" ? "request pushed (PAR)" : flow.pkce === "none" ? "no PKCE" : `PKCE ${clean(flow.pkce, 10)}`, ...(flow.scope ? [`scope=${flow.scope}`] : [])];
      if (params.prompt) detail.push(`prompt=${clean(params.prompt, 20)}`);
      flow.steps.push({ from: "B", to: "I", text: `${entry.method} ${showPath(entry.path)} (${detail.join(", ")}) → ${entry.status}` });
      if (entry.status >= 400) flow.outcome = `rejected by the provider (${entry.status})`;
      flows.push(flow);
      open.set(entry.source, flow);
      const pushed = flow.pkce === "pushed";
      if (/\b(id_)?token\b/.test(flow.responseType)) {
        note("ERROR", `implicit-flow@${client}`, `Client ${client} starts the implicit flow (response_type=${flow.responseType}): tokens are returned through the browser.`);
      }
      if (!pushed && /\bcode\b/.test(flow.responseType) && flow.pkce === "none") note("WARNING", `pkce-missing@${client}`, `Client ${client} starts the code flow without PKCE (no code_challenge in the request).`);
      if (flow.pkce === "plain") note("ERROR", `pkce-plain@${client}`, `Client ${client} uses PKCE with method plain, which gives no protection if the request is seen.`);
      if (!pushed && !params.state) note("WARNING", `state-missing@${client}`, `Client ${client} sends no state value: the application cannot tell its own logins from forged ones, unless PKCE and nonce replace it.`);
      if (!pushed && /\bopenid\b/.test(flow.scope) && !params.nonce) note("WARNING", `nonce-missing@${client}`, `Client ${client} asks for an ID token without a nonce.`);
      if (/^http:/i.test(flow.redirect) && !isLoopback(flow.redirect)) note("ERROR", `redirect-http@${client}`, `Client ${client} uses an unencrypted redirect URI (${clean(hostOf(flow.redirect))}).`);
      if (isLoopback(flow.redirect)) note("INFO", `redirect-loopback@${client}`, `Client ${client} uses a loopback redirect URI over HTTP (normal for native apps and development; compare oauth.allowHttpLoopbackRedirect).`);
      if (entry.status >= 400) note("WARNING", `authorize-rejected@${client}`, `The provider rejected authorization requests of client ${client} (for example ${entry.status}). Usually a wrong client ID or redirect URI.`);
      continue;
    }
    const flow = open.get(entry.source);
    const live = flow && entry.time - flow.last <= gap;
    if (kind === "login" && live && isIdp(entry.host)) {
      const previous = flow.steps.at(-1);
      if (previous?.text.startsWith("login")) {
        const n = Number(previous.text.match(/\((\d+) request/)?.[1] ?? 1) + 1;
        previous.text = `login: ${n === 1 ? "page" : "pages"} (${n} requests; passwords and codes of second factors are in POST bodies that logs do not show)`;
      } else {
        flow.steps.push({ from: "B", to: "I", text: "login: page (1 request; passwords and codes of second factors are in POST bodies that logs do not show)" });
      }
      flow.last = entry.time;
    } else if (kind === "callback") {
      const target = live ? flow : [...open.values()].find((f) => f.appHost === entry.host && entry.time - f.last <= gap);
      const error = params.error ? clean(params.error, 40) : "";
      if (params.code) {
        const key = hash(params.code);
        codes.set(key, (codes.get(key) ?? 0) + 1);
        if (codes.get(key)! > 1) note("ERROR", `code-reuse@${clean(entry.host)}`, `The same authorization code arrives twice at ${clean(entry.host)}. A code is valid once; a second use means a replay or a retry bug.`);
      }
      const what = error ? `error=${error}` : params.code ? "code, state" : params.access_token || params.id_token ? "tokens" : "response";
      if (target) {
        target.appHost ||= entry.host;
        target.steps.push({ from: "B", to: "A", text: `${entry.method} ${showPath(entry.path)} (${what}) → ${entry.status}` });
        target.callbackAt = params.code ? entry.time : undefined;
        target.last = entry.time;
        target.outcome = error ? `provider returned error ${error}` : params.code ? "code received, no token request seen" : "tokens returned in the URL";
        if (error) note("NOTE", `callback-error@${clean(error, 30)}`, `Logins end with error=${error}. Check whether users cancel, the session expired or the client is misconfigured.`);
      }
    } else if (kind === "token") {
      const grant = clean(body.grant_type || "", 30);
      if (entry.status >= 400) tokenErrors++;
      const candidates = flows.filter((f) => f.callbackAt !== undefined && !f.tokenMatched && entry.time >= f.callbackAt && entry.time - f.callbackAt <= 60_000 && f.idpHost === entry.host);
      const target = candidates.at(-1);
      if (target && (!grant || grant === "authorization_code")) {
        target.tokenMatched = true;
        target.steps.push({ from: "A", to: "I", text: `POST ${showPath(entry.path)} (code${target.pkce === "none" ? "" : " + code_verifier"}) → ${entry.status}` });
        target.outcome = outcomeOf(entry.status) === "ok" ? "completed" : `token request failed (${entry.status})`;
        target.last = entry.time;
      } else {
        const key = `${entry.host}|${entry.status}|${grant}`;
        const group = orphans.get(key) ?? { host: entry.host, status: entry.status, sources: new Set<string>(), count: 0, grant };
        group.count++;
        group.sources.add(entry.source);
        orphans.set(key, group);
      }
    } else if (kind === "logout" && live) {
      flow.steps.push({ from: "B", to: isIdp(entry.host) ? "I" : "A", text: `${entry.method} ${showPath(entry.path)} (logout) → ${entry.status}` });
      flow.last = entry.time;
    }
  }

  if (tokenErrors >= 3) note("WARNING", "token-errors", `${tokenErrors} requests to the token endpoint failed. Look for reused codes, wrong client secrets or expired refresh tokens.`);
  const unmatched = [...orphans.values()];
  if (unmatched.length) {
    const total = unmatched.reduce((sum, g) => sum + g.count, 0);
    note("INFO", "token-without-login", `${total} token request(s) have no login before them in these logs: refresh tokens, client credentials or logins that the logs do not show.${unmatched.some((g) => g.grant) ? "" : " Access logs do not show grant_type; a HAR file does."}`);
  }
  return { entries: sorted, flows, findings, counts, idpHosts };
}

// ---- output --------------------------------------------------------------------------------------------------------

const ARROWS: Record<string, string> = { "B>A": "->>", "B>I": "->>", "A>I": "->>", "I>B": "-->>", "A>B": "-->>", "I>A": "-->>" };

export function diagram(flow: Flow): string {
  const label = (host: string, fallback: string) => clean(host || fallback, 40);
  const lines = [
    "sequenceDiagram",
    "  participant B as Browser (user)",
    `  participant A as Application ${label(flow.appHost, "(not in the logs)")}`,
    `  participant I as Identity provider ${label(flow.idpHost, "")}`,
  ];
  for (const step of flow.steps) {
    lines.push(`  ${step.from}${ARROWS[`${step.from}>${step.to}`]}${step.to}: ${step.text.replace(/[;#]/g, ",")}`);
  }
  lines.push(`  Note over B,I: Result: ${flow.outcome.replace(/[;#]/g, ",")}`);
  return lines.join("\n");
}

export function render(analysis: Analysis, options: { maxDiagrams?: number; showAddresses?: boolean } = {}): string {
  const { flows, findings, counts, entries } = analysis;
  const sources = new Map<string, string>();
  const nameOf = (source: string) => {
    if (!sources.has(source)) sources.set(source, options.showAddresses ? clean(source, 45) : `client-${sources.size + 1}`);
    return sources.get(source)!;
  };
  const out: string[] = [];
  const first = entries[0], last = entries.at(-1);
  out.push("# Flow analysis", "");
  out.push(`- Requests read: ${entries.length}${first ? ` (${new Date(first.time).toISOString()} to ${new Date(last!.time).toISOString()})` : ""}`);
  out.push(`- Hosts: ${[...new Set(entries.map((e) => clean(e.host)))].slice(0, 12).join(", ") || "none"}`);
  out.push(`- Identity provider (host of authorization and token requests): ${analysis.idpHosts.map((h) => clean(h)).join(", ") || "not found"}`);
  const kindLine = [...counts].map(([kind, count]) => `${kind} ${count}`).join(", ");
  out.push(`- Recognised requests: ${kindLine || "none"}`, "");

  const groups = new Map<string, Flow[]>();
  for (const flow of flows) {
    const key = `${flow.client}|${flow.responseType}|${flow.pkce}|${flow.idpHost}`;
    groups.set(key, [...(groups.get(key) ?? []), flow]);
  }
  out.push("## Flows", "");
  if (!flows.length) out.push("No authorization requests found.", "");
  else {
    out.push("| Client | response_type | PKCE | Flows | Outcomes |", "| --- | --- | --- | --- | --- |");
    for (const list of groups.values()) {
      const tally = new Map<string, number>();
      for (const f of list) tally.set(f.outcome, (tally.get(f.outcome) ?? 0) + 1);
      const f = list[0];
      out.push(`| ${f.client} | ${f.responseType} | ${f.pkce} | ${list.length} | ${[...tally].map(([k, v]) => `${v}× ${k}`).join("; ")} |`);
    }
    out.push("");
    const shown = new Set<string>(), max = options.maxDiagrams ?? 3;
    let n = 0;
    const order = [...groups.values()].map((list) => list.find((f) => f.outcome === "completed") ?? list[0]);
    for (const flow of order) {
      if (n >= max) break;
      const key = `${flow.client}|${flow.responseType}|${flow.pkce}`;
      if (shown.has(key)) continue;
      shown.add(key); n++;
      out.push(`### Flow ${flow.id}: client ${flow.client}, ${flow.responseType}, seen from ${nameOf(flow.source)}`, "", "```mermaid", diagram(flow), "```", "");
    }
    if (groups.size > max) out.push(`${groups.size - max} more kind(s) of flow not drawn; raise --max-diagrams.`, "");
  }

  out.push("## Findings", "");
  if (!findings.length) out.push("None.", "");
  else for (const f of findings) out.push(`- ${f.level} ${f.key}: ${f.text}`);
  out.push("", "## Not visible in access logs", "",
    "- Request bodies (grant_type, passwords, client secrets), headers such as Authorization, and the fragment of a URL.",
    "- Whether a token or ID token is valid, which claims it has, and what an API does with it.",
    "- Flows without any request in these logs; steps in the browser only; requests that are not logged or are cached.",
    "- The link between server-side requests (token endpoint) and browser requests is inferred from the order and time. Treat it as a hypothesis.", "");
  return out.join("\n");
}

// ---- command line --------------------------------------------------------------------------------------------------

function main(argv: string[]): number {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      options: { gap: { type: "string", default: "600" }, "max-diagrams": { type: "string", default: "3" }, "show-addresses": { type: "boolean", default: false }, help: { type: "boolean", short: "h" } },
    });
  } catch (error) {
    console.error((error as Error).message);
    return 2;
  }
  const { positionals, values } = parsed;
  const gap = Number(values.gap), max = Number(values["max-diagrams"]);
  if (values.help || !positionals.length || !(gap > 0) || !(max >= 0)) {
    console.error(`Usage: flows.mts LOG_FILE... [--gap SECONDS] [--max-diagrams N] [--show-addresses]

Rebuilds login flows from access logs (common/combined format, JSON lines or HAR). Several files may come from
different servers: name each file after its server (for example idp.log), because logs without a host name use it.
Writes Markdown with Mermaid diagrams to the terminal. Exit code 1: no login requests found; 2: the call was wrong.`);
    return 2;
  }
  const entries: Entry[] = [];
  for (const file of positionals) {
    if (!existsSync(file)) { console.error(`no such file: ${file}`); return 2; }
    const name = clean(basename(file).replace(/\.(log|json|har|txt)(\.\d+)?$/i, ""), 40);
    const { entries: read, bad } = parseLog(readFileSync(file, "utf8"), name);
    if (bad) console.error(`${file}: ${bad} line(s) not understood`);
    entries.push(...read);
  }
  const analysis = analyse(entries, { gap });
  console.log(render(analysis, { maxDiagrams: max, showAddresses: values["show-addresses"] }));
  return analysis.flows.length || analysis.counts.size ? 0 : 1;
}

if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) {
  process.exitCode = main(process.argv.slice(2));
}
