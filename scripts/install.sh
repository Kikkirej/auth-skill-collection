#!/usr/bin/env bash
# Symlink every skills/* directory into an agent's skills directory, so that
# `git pull` in this repo updates all installed skills at once.
set -euo pipefail

case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*)
    # ln -s copies files here by default, so `git pull` would not update installed skills.
    echo "On Windows use PowerShell instead:" >&2
    echo "  powershell -ExecutionPolicy Bypass -File scripts\\install.ps1 -Agent claude" >&2
    exit 1 ;;
esac

REPO="$(cd "$(dirname "$0")/.." && pwd)"

usage() {
  cat <<USAGE
Usage: scripts/install.sh [--uninstall] (--agent NAME | --target DIR)...

  --agent NAME   claude | codex | copilot | cursor   (user-level directory, repeatable)
  --target DIR   any skills directory, e.g. ./.github/skills (repeatable)
  --uninstall    remove the links this script created
  -h, --help     show this help

Agent directories used:
  claude   ~/.claude/skills
  codex    ~/.agents/skills
  copilot  ~/.copilot/skills
  cursor   ~/.cursor/skills
USAGE
}

targets=(); uninstall=0
while [ $# -gt 0 ]; do
  case "$1" in
    --agent)
      [ $# -ge 2 ] || { usage; exit 2; }
      case "$2" in
        claude)  targets+=("$HOME/.claude/skills") ;;
        codex)   targets+=("$HOME/.agents/skills") ;;
        copilot) targets+=("$HOME/.copilot/skills") ;;
        cursor)  targets+=("$HOME/.cursor/skills") ;;
        *) echo "unknown agent: $2" >&2; usage; exit 2 ;;
      esac; shift 2 ;;
    --target) [ $# -ge 2 ] || { usage; exit 2; }; targets+=("$2"); shift 2 ;;
    --uninstall) uninstall=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage; exit 2 ;;
  esac
done
[ ${#targets[@]} -gt 0 ] || { usage; exit 2; }

for target in "${targets[@]}"; do
  for skill in "$REPO"/skills/*/; do
    name="$(basename "$skill")"
    link="$target/$name"
    if [ "$uninstall" = 1 ]; then
      if [ -L "$link" ] && [ "$(readlink "$link")" = "${skill%/}" ]; then
        rm "$link"; echo "removed $link"
      fi
    else
      mkdir -p "$target"
      if [ -e "$link" ] && [ ! -L "$link" ]; then
        echo "skip $link (exists and is not a symlink)" >&2; continue
      fi
      ln -sfn "${skill%/}" "$link"; echo "linked $link"
    fi
  done
done

# The skills work without a runtime, but their helper scripts are TypeScript.
check_runtime() {
  if bun --version >/dev/null 2>&1; then return; fi
  # Prints "strip" or "transform" if this Node.js runs TypeScript directly.
  case "$(node -p process.features.typescript 2>/dev/null || true)" in strip|transform) return ;; esac
  local found
  if found="$(node --version 2>/dev/null)"; then
    found="Node.js $found is too old"
  else
    found="Node.js or Bun is not installed, or not on the PATH"
  fi
  cat >&2 <<WARNING

WARNING: $found.
  The skills are installed and usable, but helper scripts such as the auth policy check will not run.
  Install one of these, then open a new terminal:
    Node.js 22.18 or newer   https://nodejs.org
    Bun                      https://bun.sh
WARNING
}
[ "$uninstall" = 1 ] || check_runtime
