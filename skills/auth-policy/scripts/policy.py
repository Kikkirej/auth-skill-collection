#!/usr/bin/env python3
"""Show or check the auth policy that applies to a project.

Layers: shipped default < shared policy < project policy.
Needs Python 3.8+ and nothing else. See ../SKILL.md for the rules.
"""
import argparse
import datetime
import json
import os
import pathlib
import re
import sys

REFERENCES = pathlib.Path(__file__).resolve().parent.parent / "references"
FILE_NAME = "auth-policy.json"
SCOPES = ("client", "provider", "api", "account")
META = ("$schema", "schemaVersion", "extends", "exceptions")
KEYWORDS = {
    "$schema", "title", "description", "type", "properties", "additionalProperties", "required",
    "items", "enum", "pattern", "minimum", "maximum", "minLength", "minItems", "uniqueItems",
    "x-scope", "x-stricter", "x-order", "x-maxDuration",
}
STRICTER = ("lower", "higher", "true", "false", "fewer", "more", "order")
TYPES = {"string": str, "array": list, "object": dict, "boolean": bool, "integer": int, "null": type(None)}
# The first value must not exceed the second; null means no limit.
ORDERED_PAIRS = (
    ("session.idleTimeout", "session.absoluteTimeout"),
    ("tokens.refreshTokenIdleLifetime", "tokens.refreshTokenMaxLifetime"),
    ("password.minLength", "password.maxLengthAtLeast"),
)


class PolicyError(Exception):
    """The policy cannot be read at all, for example broken JSON or a missing shared file."""


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key {key!r}")
        result[key] = value
    return result


def read_json(path):
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique_object)
    except (OSError, ValueError) as error:
        raise PolicyError(f"{path}: {error}") from error
    if not isinstance(data, dict):
        raise PolicyError(f"{path}: must contain a JSON object")
    return data


def seconds(text):
    days, hours, minutes, secs = (
        int(m.group(1)) if m else 0 for m in (re.search(rf"(\d+){unit}", text) for unit in "DHMS"))
    return ((days * 24 + hours) * 60 + minutes) * 60 + secs


def is_type(value, name):
    if name == "integer" and isinstance(value, bool):
        return False
    return isinstance(value, TYPES[name])


def problems(value, schema, path):
    """Check a value against the subset of JSON Schema used by policy.schema.json."""
    types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
    if not any(is_type(value, t) for t in types):
        return [f"{path}: expected {' or '.join(types)}, got {json.dumps(value)}"]
    found = []
    if "enum" in schema and value not in schema["enum"]:
        found.append(f"{path}: {json.dumps(value)} is not allowed; use one of {json.dumps(schema['enum'])}")
    if isinstance(value, str):
        if "pattern" in schema and not re.fullmatch(schema["pattern"], value, re.ASCII):
            found.append(f"{path}: {json.dumps(value)} has the wrong format (durations look like PT15M or P30D)"
                         if schema["pattern"].startswith("^P") else f"{path}: {json.dumps(value)} has the wrong format")
        elif "x-maxDuration" in schema and seconds(value) > seconds(schema["x-maxDuration"]):
            found.append(f"{path}: {value} is above the fixed limit of {schema['x-maxDuration']}")
        if len(value) < schema.get("minLength", 0):
            found.append(f"{path}: must not be empty")
    elif is_type(value, "integer"):
        if value < schema.get("minimum", value):
            found.append(f"{path}: {value} is below the fixed minimum of {schema['minimum']}")
        if value > schema.get("maximum", value):
            found.append(f"{path}: {value} is above the fixed maximum of {schema['maximum']}")
    elif isinstance(value, list):
        if len(value) < schema.get("minItems", 0):
            found.append(f"{path}: needs at least {schema['minItems']} entry")
        if schema.get("uniqueItems") and len({json.dumps(v, sort_keys=True) for v in value}) < len(value):
            found.append(f"{path}: contains duplicates")
        for index, item in enumerate(value):
            found += problems(item, schema["items"], f"{path}[{index}]")
    elif isinstance(value, dict):
        found += [f"{path}: missing {key!r}" for key in schema.get("required", []) if key not in value]
        for key, item in value.items():
            if key in schema["properties"]:
                found += problems(item, schema["properties"][key], f"{path}.{key}")
            else:
                found.append(f"{path}: unknown key {key!r}")
    return found


def parameters(schema, prefix=""):
    """Map every policy parameter ('password.minLength') to its schema."""
    result = {}
    for key, sub in schema["properties"].items():
        if not prefix and key in META:
            continue
        path = prefix + key
        if sub["type"] == "object":
            result.update(parameters(sub, path + "."))
        else:
            result[path] = sub
    return result


def weaker(new, old, schema):
    """Is `new` less strict than `old`?"""
    rule = schema.get("x-stricter")
    if rule is None or new == old:
        return False
    if rule in ("true", "false"):
        return new is not (rule == "true")
    if rule == "fewer":
        return not set(new) <= set(old)
    if rule == "more":
        return not set(new) >= set(old)
    if rule == "order":
        def rank(value):
            return next(i for i, level in enumerate(schema["x-order"])
                        if value == level or (isinstance(level, list) and value in level))
        return rank(new) < rank(old)
    if new is None or old is None:  # null means no limit
        return new is None
    if isinstance(new, str):
        new, old = seconds(new), seconds(old)
    return new > old if rule == "lower" else new < old


def find_project(start):
    """Nearest auth-policy.json up to the repository root; outside a repository only `start` itself."""
    start = start.resolve()
    folders = [start, *start.parents]
    root = next((i for i, folder in enumerate(folders) if (folder / ".git").exists()), 0)
    return next((f / FILE_NAME for f in folders[:root + 1] if (f / FILE_NAME).is_file()), None)


def resolve(text, base, home):
    return home / text[2:] if text.startswith("~/") else base / text


def load_layers(cwd, project=None, env=None, home=None):
    """Return [(layer name, path, data)] from weakest to strongest precedence."""
    env = os.environ if env is None else env
    home = home or pathlib.Path.home()
    layers = []
    project = resolve(str(project), cwd, home) if project else find_project(cwd)
    if project:
        layers.append(("project", project, read_json(project)))

    shared, origin = None, None
    extends = layers[0][2].get("extends") if layers else None
    if extends is not None:
        if not isinstance(extends, str) or not extends or "\\" in extends:
            raise PolicyError(f"{project}: 'extends' must be a path with forward slashes")
        shared, origin = resolve(extends, project.parent, home), f"'extends' in {project}"
    elif env.get("AUTH_POLICY_SHARED"):
        shared, origin = resolve(env["AUTH_POLICY_SHARED"], cwd, home), "AUTH_POLICY_SHARED"
    elif (home / ".auth-policy" / FILE_NAME).is_file():
        shared, origin = home / ".auth-policy" / FILE_NAME, "home folder"
    if shared:
        if not shared.is_file():
            raise PolicyError(f"shared policy not found: {shared} (from {origin})")
        data = read_json(shared)
        if "extends" in data:
            raise PolicyError(f"{shared}: a shared policy cannot use 'extends'")
        if not (layers and shared.resolve() == project.resolve()):
            layers.insert(0, ("shared", shared, data))

    default = REFERENCES / "default-policy.json"
    layers.insert(0, ("default", default, read_json(default)))
    for _, path, data in layers:
        version = data.get("schemaVersion")
        if version != 1 or isinstance(version, bool):
            raise PolicyError(f"{path}: 'schemaVersion' must be 1")
    return layers


def collect(data, schema, wanted, label, errors, warnings, prefix=""):
    """Validate the wanted parameters in one layer and return them as {path: value}."""
    values = {}
    for key, value in data.items():
        path = prefix + key
        if not prefix and key in META:
            continue
        sub = schema["properties"].get(key)
        if sub is None:
            if prefix and any(p.startswith(prefix) for p in wanted):
                errors.append(f"{label}: {path}: unknown parameter")
            elif not prefix:
                # Sections without a scope: an error in a full check, a hint in a narrowed one.
                full = wanted == set(parameters(schema))
                (errors if full else warnings).append(f"{label}: {path}: unknown section")
        elif sub["type"] == "object":
            if any(p.startswith(path + ".") for p in wanted):
                if isinstance(value, dict):
                    values.update(collect(value, sub, wanted, label, errors, warnings, path + "."))
                else:
                    errors.append(f"{label}: {path}: expected object")
        elif path in wanted:
            found = problems(value, sub, path)
            errors += [f"{label}: {p}" for p in found]
            if not found:
                values[path] = value
    return values


def read_exceptions(data, schema, known, wanted, label, today, errors):
    """Return {path: still valid} for the exceptions recorded in one layer."""
    result = {}
    entries = data.get("exceptions", [])
    if not isinstance(entries, list):
        errors.append(f"{label}: exceptions: expected array")
        return result
    full = wanted == set(known)
    for index, entry in enumerate(entries):
        path = entry.get("path") if isinstance(entry, dict) else None
        if not full and not (isinstance(path, str) and path in wanted):
            continue
        where = f"exceptions[{index}]"
        found = problems(entry, schema["properties"]["exceptions"]["items"], where)
        if not found and path not in known:
            found.append(f"{where}: unknown parameter {path!r}")
        valid = True
        if not found and "expires" in entry:
            try:
                valid = datetime.date(*map(int, entry["expires"].split("-"))) >= today
            except ValueError:
                found.append(f"{where}: {entry['expires']} is not a date")
        errors += [f"{label}: {p}" for p in found]
        if not found:
            result[path] = result.get(path, False) or valid
    return result


def evaluate(layers, scopes=(), keys=(), today=None):
    """Merge and check. Returns values, sources, errors, warnings and accepted exceptions."""
    today = today or datetime.date.today()
    schema = read_json(REFERENCES / "policy.schema.json")
    known = parameters(schema)
    for key in keys:
        if not any(p == key or p.startswith(key + ".") for p in known):
            raise PolicyError(f"unknown parameter or section: {key}")
    wanted = {p for p, s in known.items()
              if (not scopes or set(scopes) & set(s["x-scope"]))
              and (not keys or any(p == k or p.startswith(k + ".") for k in keys))}
    values, sources, errors, warnings, accepted = {}, {}, [], [], []
    for name, file, data in layers:
        new = collect(data, schema, wanted, name, errors, warnings)
        exceptions = read_exceptions(data, schema, known, wanted, name, today, errors)
        for path, value in new.items():
            if path in values and weaker(value, values[path], known[path]):
                text = (f"{name}: {path}: {json.dumps(value)} is weaker than "
                        f"{json.dumps(values[path])} ({sources[path]})")
                if exceptions.get(path):
                    accepted.append(text)
                else:
                    warnings.append(text + ("; exception expired" if path in exceptions else "; no exception recorded"))
            if path not in values or value != values[path]:
                values[path], sources[path] = value, name
    for low, high in ORDERED_PAIRS:
        a, b = values.get(low), values.get(high)
        if low in values and high in values and b is not None:
            if a is None or (seconds(a) > seconds(b) if isinstance(a, str) else a > b):
                errors.append(f"{low} ({json.dumps(a)}) must not exceed {high} ({json.dumps(b)})")
    if values.get("session.cookieHostPrefix") and values.get("session.cookieSecure") is False:
        errors.append("session.cookieHostPrefix needs session.cookieSecure")
    ordered = {p: values[p] for p in known if p in values}
    return ordered, sources, errors, warnings, accepted


def check_definition():
    """Check the shipped schema and default themselves; used by scripts/validate.sh."""
    schema = read_json(REFERENCES / "policy.schema.json")
    default = read_json(REFERENCES / "default-policy.json")
    errors = []

    def walk(node, path):
        errors.extend(f"schema {path}: unsupported keyword {k!r}" for k in node if k not in KEYWORDS)
        for key, sub in node.get("properties", {}).items():
            walk(sub, f"{path}.{key}")
        if "items" in node:
            walk(node["items"], f"{path}[]")

    walk(schema, "$")
    known = parameters(schema)
    for path, sub in known.items():
        if not sub.get("x-scope") or set(sub["x-scope"]) - set(SCOPES):
            errors.append(f"schema {path}: needs x-scope with values from {SCOPES}")
        if not sub.get("description"):
            errors.append(f"schema {path}: needs a description")
        if sub.get("x-stricter", "lower") not in STRICTER:
            errors.append(f"schema {path}: unknown x-stricter {sub['x-stricter']!r}")
        if sub.get("x-stricter") == "order":
            levels = [v for level in sub["x-order"] for v in (level if isinstance(level, list) else [level])]
            if sorted(levels) != sorted(sub["enum"]):
                errors.append(f"schema {path}: x-order must list every enum value once")
    values, _, found, _, _ = evaluate([("default", None, default)])
    errors += found
    errors += [f"default: {p}: missing" for p in known if p not in values]
    return errors


def main(argv=None):
    parser = argparse.ArgumentParser(description="Show or check the auth policy that applies to a project.")
    parser.add_argument("command", choices=("show", "check"))
    parser.add_argument("--scope", action="append", default=[], choices=SCOPES, help="only this scope (repeatable)")
    parser.add_argument("--key", action="append", default=[], metavar="PATH",
                        help="only this parameter or section, e.g. tokens or password.minLength (repeatable)")
    parser.add_argument("--project", metavar="FILE", help="project policy to use instead of searching for one")
    parser.add_argument("--strict", action="store_true", help="also fail on weaker values without a valid exception")
    args = parser.parse_args(argv)
    try:
        layers = load_layers(pathlib.Path.cwd(), args.project)
        values, sources, errors, warnings, accepted = evaluate(layers, args.scope, args.key)
    except PolicyError as error:
        print(f"ERROR {error}", file=sys.stderr)
        return 1
    for name, path, _ in layers:
        print(f"# {name}: {path}")
    if args.command == "show":
        for path, value in values.items():
            print(f"{path} = {json.dumps(value)}  [{sources[path]}]")
    for label, items in (("ACCEPTED", accepted), ("WARNING", warnings), ("ERROR", errors)):
        for item in items:
            print(f"{label} {item}")
    if not errors and not warnings and args.command == "check":
        print(f"OK: {len(values)} parameter(s) checked")
    return 1 if errors or (args.strict and warnings) else 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):  # non-ASCII paths on Windows consoles
        sys.stdout.reconfigure(errors="backslashreplace")
        sys.stderr.reconfigure(errors="backslashreplace")
    sys.exit(main())
