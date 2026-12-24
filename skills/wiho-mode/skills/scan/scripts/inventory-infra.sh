#!/usr/bin/env bash
# Read-only list of the operating system and its tools.
# Prints: ecosystem <TAB> name <TAB> version <TAB> source. Prints no hostname.
set -u
row() { printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4"; }

os=$(uname -s)
if [ "$os" = Darwin ]; then
	row - macos "$(sw_vers -productVersion) ($(sw_vers -buildVersion))" system
elif [ -r /etc/os-release ]; then
	. /etc/os-release
	row - "${ID:-linux}" "${VERSION_ID:-unknown}" system
fi
row - kernel "$(uname -r)" system

for t in ssh openssl gpg curl git sudo bash zsh python3 node php docker nginx; do
	paths=$(type -aP "$t" 2>/dev/null | awk '!seen[$0]++')
	if [ -z "$paths" ]; then row - "$t" "not installed" -; continue; fi
	while IFS= read -r p; do
		case "$t" in
		ssh) v=$("$p" -V 2>&1) ;;
		openssl) v=$("$p" version 2>&1) ;;
		nginx) v=$("$p" -v 2>&1) ;;
		*) v=$("$p" --version 2>&1 </dev/null) ;;
		esac
		row - "$t" "$(printf '%s\n' "$v" | head -1 | tr '\t' ' ')" "$p"
	done <<<"$paths"
done

if command -v brew >/dev/null 2>&1; then
	HOMEBREW_NO_AUTO_UPDATE=1 brew list --versions 2>/dev/null |
		while read -r n v; do row - "$n" "${v##* }" homebrew; done
fi
if command -v dpkg-query >/dev/null 2>&1; then
	case "${ID:-}" in
	ubuntu) eco="Ubuntu:${VERSION_ID}"; case "${VERSION:-}" in *LTS*) eco="$eco:LTS" ;; esac ;;
	debian) eco="Debian:${VERSION_ID}" ;;
	*) eco=- ;;
	esac
	dpkg-query -W -f='${source:Package}\t${source:Version}\n' | sort -u |
		while IFS=$'\t' read -r n v; do row "$eco" "$n" "$v" dpkg; done
elif command -v apk >/dev/null 2>&1; then
	eco="Alpine:v$(printf '%s' "${VERSION_ID:-}" | cut -d. -f1,2)"
	awk -F: '/^V:/{v=$2} /^o:/{print $2"\t"v}' /lib/apk/db/installed | sort -u |
		while IFS=$'\t' read -r n v; do row "$eco" "$n" "$v" apk; done
elif command -v rpm >/dev/null 2>&1; then
	rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\n' | sort -u |
		while IFS=$'\t' read -r n v; do row - "$n" "$v" rpm; done
fi

# Everything else that is installed. npm, PyPI, and RubyGems rows get exact OSV matching.
have() { command -v "$1" >/dev/null 2>&1; }
if have brew; then
	HOMEBREW_NO_AUTO_UPDATE=1 brew list --cask --versions 2>/dev/null |
		while read -r n v; do row - "$n" "${v##* }" homebrew-cask; done
fi
if [ "$os" = Darwin ]; then
	for app in /Applications/*.app /Applications/*/*.app "$HOME"/Applications/*.app; do
		[ -f "$app/Contents/Info.plist" ] || continue
		v=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$app/Contents/Info.plist" 2>/dev/null)
		row - "$(basename "$app" .app)" "${v:-unknown}" app
	done
fi
if have npm && have python3; then
	npm ls -g --all --json 2>/dev/null | python3 -I -c '
import json, sys
def walk(node):
    for name, p in (node.get("dependencies") or {}).items():
        if p.get("version"):
            seen.add((name, p["version"]))
        walk(p)
seen = set()
try:
    walk(json.load(sys.stdin))
except ValueError:
    pass
for name, version in sorted(seen):
    print("npm", name, version, "npm-global", sep="\t")'
fi
for py in $(type -aP python3 2>/dev/null | awk '!seen[$0]++') "$HOME"/.local/pipx/venvs/*/bin/python; do
	[ -x "$py" ] || continue
	"$py" -I -c '
import importlib.metadata as m, sys
for d in m.distributions():
    if d.metadata["Name"]:
        print("PyPI", d.metadata["Name"].lower().replace("_", "-"), d.version, sys.argv[1], sep="\t")' "$py" 2>/dev/null | sort -u
done
for g in $(type -aP gem 2>/dev/null | awk '!seen[$0]++'); do
	"$g" list --local 2>/dev/null | sed -nE 's/^([A-Za-z0-9_.-]+) \((.*)\)$/\1 \2/p' | while read -r n vs; do
		printf '%s\n' "$vs" | tr ',' '\n' | sed -E 's/default://; s/^ +//; s/ .*//' |
			while read -r v; do [ -n "$v" ] && row RubyGems "$n" "$v" "$g"; done
	done
done
for d in "$HOME"/.vscode/extensions "$HOME"/.cursor/extensions; do
	[ -f "$d/extensions.json" ] && have python3 && python3 -I -c '
import json, sys
for e in json.load(open(sys.argv[1])):
    print("-", e["identifier"]["id"], e["version"], "editor-extension", sep="\t")' "$d/extensions.json" 2>/dev/null
done
exit 0
