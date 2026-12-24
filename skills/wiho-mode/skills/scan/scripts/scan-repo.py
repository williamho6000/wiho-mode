#!/usr/bin/env python3
"""Find code in a repo that could be malicious, and every dependency file in it.

Usage: scan-repo.py <folder> [--untrusted] [--out FILE] [--show N]
  --untrusted  for code from a stranger: also reads node_modules, vendor, git hooks, and git-ignored files
Read-only and offline. It never runs, imports, or installs anything from the repo.
.env files are never opened. Every hit is a lead to read, not a verdict.
Exit 0 when every file was read, 3 when some were NOT CHECKED, 2 on bad input.
"""
import argparse, json, os, re, subprocess, sys
from concurrent.futures import ProcessPoolExecutor

LIMIT = int(os.environ.get("SCAN_MAX_MB", 3)) * 1_000_000
SKIP_DIRS = {".git", "node_modules", "vendor", ".next", ".nuxt", ".venv", "venv", "__pycache__"}
JS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".vue", ".svelte")
SHELL = (".sh", ".bash", ".zsh", ".yml", ".yaml", ".json", "dockerfile", "makefile", ".toml")
CODE = JS + (".php", ".py", ".rb", ".go", ".sh", ".bash", ".zsh", ".ps1", ".pl", ".lua", ".java", ".rs")
LOCKS = {"pnpm-lock.yaml": 1, "yarn.lock": 1, "package-lock.json": 1, "composer.lock": 1, "npm-shrinkwrap.json": 0, "bun.lock": 0, "bun.lockb": 0,
         "go.sum": 0, "poetry.lock": 0, "uv.lock": 0, "Pipfile.lock": 0, "requirements.txt": 0, "Gemfile.lock": 0, "Cargo.lock": 0,
         "pom.xml": 0, "build.gradle": 0, "build.gradle.kts": 0, "packages.lock.json": 0, "pubspec.lock": 0, "Podfile.lock": 0}

RULES = [
    ("HIGH", "runs hidden or decoded text", CODE, r"(?:\beval|\bnew Function|\bFunction|\bexec|\bassert|\bcreate_function)\s*\(\s*(?:\w+\.)*(?:atob|Buffer\.from|base64_decode|gzinflate|gzuncompress|str_rot13|unescape|b64decode|bytes\.fromhex|zlib\.decompress|decompress)\b"),
    ("HIGH", "runs text it downloaded or received", CODE, r"(?:\beval|\bFunction|\bFunction\.constructor|constructor\.constructor)\s*\)?\s*\([^;\n]{0,80}\b(?:res|resp|response|result|body|payload|err|error)\b(?:\.\w+)*\.(?:data|body|text|content|cookie|message|responseText)\b|\bFunction\.constructor\s*\)?\s*\("),
    ("HIGH", "hidden web address", CODE + SHELL, r"[\"'`]aHR0c(?:HM6|DovL)[A-Za-z0-9+/=]{6,}[\"'`]|(?:\\x68\\x74\\x74\\x70)"),
    ("HIGH", "runs a file that is not code", CODE + SHELL, r"\b(?:node|python3?|bash|sh|php)\s+[\w./-]+\.(?:woff2?|ttf|otf|eot|png|jpe?g|gif|ico|svg|webp|pdf|css|md|txt|map)\b"),
    ("HIGH", "PHP web shell shape", (".php",), r"\b(?:eval|assert|system|exec|shell_exec|passthru|popen|proc_open)\s*\(\s*[^;\n]{0,60}\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b|\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]]+\]\s*\("),
    ("HIGH", "downloads and runs a script", CODE + SHELL, r"\b(?:curl|wget)\b[^\n|;]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\b(?:ba|z)?sh\s+(?:-c\s+)?[\"']?(?:<\(|\$\()\s*(?:curl|wget)|\biex\b[^\n]{0,80}DownloadString|DownloadString[^\n]{0,80}\biex\b"),
    ("HIGH", "reverse shell shape", CODE + SHELL, r"/dev/tcp/|\bnc(?:at)?\s+(?:-\w+\s+)*-e\s|\bbash\s+-i\s*>&|pty\.spawn\("),
    ("HIGH", "sends data to a drop site", CODE + SHELL, r"(?<![\w-])(?:webhook\.site|discord(?:app)?\.com/api/webhooks|api\.telegram\.org(?=/bot)|requestbin|pipedream\.net|burpcollaborator|oast\.(?:fun|pro|live|site|online|me)|interact\.sh|transfer\.sh|pastebin\.com/raw|ngrok(?:-free)?\.(?:io|app))(?![\w-])"),
    ("HIGH", "obfuscated names", CODE, r"_0x[0-9a-f]{4,}\b[^\n]{0,200}_0x[0-9a-f]{4,}\b"),
    ("HIGH", "crypto miner or wallet drainer", CODE + SHELL, r"stratum\+tcp://|\bxmrig\b|\bcoinhive\b|cryptonight"),
    ("MEDIUM", "touches credential files", CODE + SHELL, r"\.ssh/(?:id_|authorized_keys)|\.aws/credentials|\.config/gcloud|\.docker/config\.json|\.git-credentials|Login Data|\.kube/config|wallet\.dat|/etc/shadow"),
    ("MEDIUM", "contacts a bare IP address", CODE + SHELL, r"https?://(?!127\.|0\.0\.0\.0|10\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.)\d{1,3}(?:\.\d{1,3}){3}\b"),
    ("MEDIUM", "long encoded blob", CODE, r"[\"'`][A-Za-z0-9+/]{1500,}={0,2}[\"'`]|(?:\\x[0-9a-fA-F]{2}){60,}"),
    ("LOW", "runs system commands", JS + (".php", ".py", ".rb"), r"require\(\s*['\"](?:node:)?child_process|from\s+['\"](?:node:)?child_process|\b(?:shell_exec|passthru|proc_open|popen)\s*\(|subprocess\.\w+\([^\n]{0,200}shell\s*=\s*True|\bos\.system\s*\("),
    ("LOW", "builds code from text", CODE, r"(?<![\w.$>:])eval\s*\(\s*[^)\s]|\bnew Function\s*\("),
]
RULES = [(sev, what, ends, re.compile(rx)) for sev, what, ends, rx in RULES]
HIDDEN = re.compile("[\u202a-\u202e\u2066-\u2069]|[\U000e0000-\U000e007f]{2,}|[\ufe00-\ufe0f\U000e0100-\U000e01ef]{4,}|(?<=[A-Za-z0-9_])[\u200b\u2060]+(?=[A-Za-z0-9_])")
MAGIC = {b"\x7fELF": "Linux program", b"MZ": "Windows program", b"\xcf\xfa\xed\xfe": "Mac program", b"\xca\xfe\xba\xbe": "Mac program or Java class", b"\x00asm": "WebAssembly"}
ASSET = (".woff", ".woff2", ".ttf", ".otf", ".eot", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".pdf")
SCRIPTY = re.compile(r"\brequire\s*\(|\beval\s*\(|\bfunction\b[^\n]{0,40}\(|child_process|<\?php|^#!", re.M)
GIT_RUNS = re.compile(r"^\s*(?:fsmonitor|hooksPath|sshCommand|pager|editor|askPass|clean|smudge|process|textconv|helper)\s*=.*$", re.M | re.I)
HOOKS = ("preinstall", "install", "postinstall", "prepare", "prepublish", "preprepare", "postprepare")


def installed(rel):
    return "node_modules/" in rel or rel.startswith("vendor/")


def tidy(text):
    text = re.sub(r"[A-Za-z0-9_\-+/=]{28,}", lambda m: m.group()[:8] + "...", " ".join(text.split()))
    return text.encode("ascii", "backslashreplace").decode()[:130]


def list_files(repo, untrusted):
    if untrusted:
        found = []
        for base, dirs, files in os.walk(repo):
            here = os.path.relpath(base, repo)
            if os.path.basename(base) == ".git":
                dirs[:] = [d for d in dirs if d == "hooks"]
                files = [f for f in files if f == "config"]
            found += [os.path.normpath(os.path.join(here, d)) for d in dirs if os.path.islink(os.path.join(base, d))]
            found += [os.path.normpath(os.path.join(here, f)) for f in files if not f.endswith(".sample")]
        return sorted(found), True
    p = subprocess.run(["git", "-c", "core.fsmonitor=false", "-C", repo, "ls-files", "-z", "-co", "--exclude-standard"], capture_output=True)
    if p.returncode == 0:
        return sorted({os.fsdecode(f) for f in p.stdout.split(b"\0") if f}), True
    found = []
    for base, dirs, files in os.walk(repo):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        found += [os.path.relpath(os.path.join(base, f), repo) for f in files]
    return sorted(found), False


def manifest_leads(rel, text):
    name = os.path.basename(rel)
    try:
        data = json.loads(re.sub(r"^\s*//.*$", "", text, flags=re.M))
    except ValueError:
        return
    if not isinstance(data, dict):
        return
    if name in ("package.json", "composer.json"):
        scripts = data.get("scripts") if isinstance(data.get("scripts"), dict) else {}
        for hook, cmd in scripts.items():
            if hook in HOOKS or (name == "composer.json" and re.match(r"(pre|post)-(install|update|autoload|root|create)", hook)):
                yield "MEDIUM", "runs by itself on install", hook, f"{hook}: {json.dumps(cmd)}"
        for group in ("dependencies", "devDependencies", "optionalDependencies"):
            for dep, spec in (data.get(group) or {}).items() if isinstance(data.get(group), dict) else ():
                if isinstance(spec, str) and re.match(r"(https?:|git|github:|gitlab:|bitbucket:|[\w.-]+/[\w.-]+(#|$))", spec):
                    yield "MEDIUM", "package not from the registry", f'"{dep}"', f"{dep}: {spec}"
    elif rel.endswith(".vscode/tasks.json") and "folderOpen" in text:
        yield "HIGH", "runs when the folder is opened", "folderOpen", "VS Code task with runOn folderOpen"
    elif name in ("devcontainer.json", ".devcontainer.json"):
        for hook in ("initializeCommand", "onCreateCommand", "postCreateCommand", "postStartCommand", "postAttachCommand"):
            if hook in data:
                yield "HIGH" if hook == "initializeCommand" else "MEDIUM", "runs when the dev container opens", hook, f"{hook}: {json.dumps(data[hook])}"
    elif re.search(r"\.(claude|cursor)/(settings(\.local)?|hooks)\.json$", rel) and data.get("hooks"):
        yield "MEDIUM", "AI tool hook runs commands", '"hooks"', json.dumps(data["hooks"])


def workflow_leads(text):
    if re.search(r"\bpull_request_target\b", text) and re.search(r"github\.event\.pull_request\.head|github\.head_ref", text):
        yield "HIGH", "CI may run a stranger's code with secrets", "pull_request_target", "pull_request_target uses the pull request's own code or branch name"
    for m in re.finditer(r"^\s*-?\s*uses:\s*['\"]?([\w.-]+)/([\w./-]+)@([\w./-]+)", text, re.M):
        if m.group(1) not in ("actions", "github") and not re.fullmatch(r"[0-9a-f]{40}", m.group(3)):
            yield "LOW", "CI action not pinned to a commit", m.group(0).strip(), m.group(0)
    for m in re.finditer(r"run:[^\n]*\$\{\{\s*github\.(?:event\.(?:issue|comment|pull_request|review)\.\w*(?:title|body|head)|head_ref)", text):
        yield "HIGH", "CI puts a stranger's text in a command", m.group(0), m.group(0)


def check(job):
    repo, rel = job
    path, name, leads = os.path.join(repo, rel), os.path.basename(rel), []
    if name.startswith(".env"):
        return rel, "env", leads
    if os.path.islink(path):
        target = os.path.realpath(path)
        if not (target + os.sep).startswith(os.path.realpath(repo) + os.sep):
            leads.append(("MEDIUM", "link points outside the repo", rel, 0, tidy(os.readlink(path))))
        return rel, "link", leads
    if not os.path.isdir(path) and not os.path.isfile(path):
        return rel, "unreadable: not a normal file", leads
    if os.path.isdir(path):
        return rel, "submodule", leads
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            raw = f.read(LIMIT + 1)
    except OSError as e:
        return rel, f"unreadable: {e.strerror}", leads
    kind = next((v for k, v in MAGIC.items() if raw.startswith(k)), None)
    if kind and b"\0" in raw[:4096]:
        return rel, "binary", [("MEDIUM", "compiled program in the repo", rel, 0, f"{kind}, {size} bytes")]
    if b"\0" in raw[:4096]:
        return rel, "binary", leads
    low = rel.lower()
    if name in LOCKS:
        text = raw.decode("utf-8", "replace") if size <= LIMIT else open(path, encoding="utf-8", errors="replace").read()
        for m in re.finditer(r"(?:resolved\"?:? \"?|tarball: |\"url\": \")((?:git\+|http:)[^\s\"',}]+)", text):
            leads.append(("MEDIUM", "package not from the registry", rel, text.count("\n", 0, m.start()) + 1, tidy(m.group(1))))
        return rel, "ok", leads
    if size > LIMIT:
        return rel, "too large", leads
    text = raw.decode("utf-8", "replace")

    def add(sev, what, at, shown):
        start = text.rfind("\n", 0, at) + 1
        leads.append((sev, what, rel, text.count("\n", 0, at) + 1, tidy(shown or text[max(start, at - 30):at + 160].split("\n")[0])))

    if low.endswith(ASSET) and SCRIPTY.search(text):
        add("HIGH", "code hidden in a font or image file", SCRIPTY.search(text).start(), "")
    if low.endswith(".svg") and re.search(r"<script|\bon(?:load|error)\s*=", text, re.I):
        add("MEDIUM", "script inside an SVG", re.search(r"<script|\bon(?:load|error)\s*=", text, re.I).start(), "")
    if "/.git/hooks/" in "/" + low:
        add("HIGH", "git hook came with the download", 0, "")
    if ("/" + low).endswith("/.git/config"):
        for m in GIT_RUNS.finditer(text):
            add("HIGH", "git setting runs a command", m.start(), m.group())
    ends = low if "." in name else name.lower()
    if name.lower().startswith("dockerfile"):
        ends = "dockerfile"
    for sev, what, suffixes, rx in RULES:
        if ends.endswith(suffixes):
            for n, m in enumerate(rx.finditer(text)):
                if n == 20:
                    break
                add(sev, what, m.start(), "")
    if ends.endswith(CODE + SHELL + (".md", ".mdc", ".txt")):
        m = HIDDEN.search(text)
        if m:
            add("HIGH", "invisible characters", m.start(), "")
    if low.endswith(CODE) and ".min." not in low:
        m = re.search(r"[ \t]{200,}\S", text)
        if m:
            add("HIGH", "code pushed far off screen", m.start(), text[m.end() - 1:m.end() + 120])
    if name.endswith(".json"):
        for sev, what, needle, shown in manifest_leads(rel, text):
            add(sev, what, max(text.find(needle), 0), shown)
    if ".github/workflows/" in "/" + low:
        for sev, what, needle, shown in workflow_leads(text):
            add(sev, what, max(text.find(needle), 0), shown)
    if installed(rel):
        leads = [l for l in leads if l[0] == "HIGH"]
    return rel, "ok", leads


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("repo")
    ap.add_argument("--untrusted", action="store_true")
    ap.add_argument("--out")
    ap.add_argument("--show", type=int, default=6)
    a = ap.parse_args()
    if not os.path.isdir(a.repo):
        ap.error("give a folder")
    repo = os.path.abspath(a.repo)
    files, tracked = list_files(repo, a.untrusted)
    if not files:
        print("No files found.", file=sys.stderr)
        return 2
    with ProcessPoolExecutor(min(6, os.cpu_count() or 2)) as pool:
        results = list(pool.map(check, [(repo, f) for f in files], chunksize=64))
    leads = [dict(zip(("level", "what", "file", "line", "text"), l)) for _, _, found in results for l in found]
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    leads.sort(key=lambda l: (order[l["level"]], l["what"], l["file"], l["line"]))
    missed = {f: s for f, s, _ in results if s in ("too large", "submodule") or s.startswith("unreadable")}
    env = [f for f, s, _ in results if s == "env"]
    if a.untrusted:
        missed.update({f: ".env file, may hold the attacker's address, ask the user to look" for f in env})
    own = [f for f in files if not installed(f)]
    deps = {}
    for f in own:
        if os.path.basename(f) in LOCKS:
            deps.setdefault(os.path.dirname(f) or ".", []).append(os.path.basename(f))
    bare = []
    for f in own:
        if os.path.basename(f) in ("package.json", "composer.json"):
            up, found = os.path.dirname(f), False
            while not found:
                found = (up or ".") in deps
                if not up:
                    break
                up = os.path.dirname(up)
            if not found:
                bare.append(f)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            json.dump({"files": len(files), "leads": leads, "not_checked": missed, "env_files": env, "dependency_files": deps, "no_lockfile": bare}, f, indent=1)

    print(f"Files: {len(files)}{'' if tracked else ' (not a git repo, so skipped ' + ', '.join(sorted(SKIP_DIRS)) + ')'}")
    print("Leads to read, not verdicts: " + ", ".join(f"{sum(l['level'] == s for l in leads)} {s}" for s in order))
    groups = {}
    for l in leads:
        groups.setdefault((l["level"], l["what"]), []).append(l)
    for (level, what), found in groups.items():
        print(f"  {level} {what}: {len(found)} in {len({l['file'] for l in found})} files")
        for l in found[:a.show if level != "LOW" else 2]:
            print(f"    {tidy(l['file'])}:{l['line']} | {l['text']}")
        if len(found) > (a.show if level != "LOW" else 2):
            print("    ... more in --out")
    print("Dependency files:" + ("" if deps else " none"))
    for folder, names in sorted(deps.items()):
        yes, no = [n for n in names if LOCKS[n]], [n for n in names if not LOCKS[n]]
        print(f"  {folder}: " + "; ".join(([f"scan-deps.py reads {', '.join(yes)}"] if yes else []) + ([f"needs that stack's own audit: {', '.join(no)}"] if no else [])))
    if bare:
        print(f"No lockfile, so exact versions are unknown: {', '.join(map(tidy, bare[:10]))}")
    print(f".env files, never opened: {', '.join(env) or 'none'}")
    print(f"NOT CHECKED: {len(missed)}")
    for f, why in list(missed.items())[:15]:
        print(f"  {tidy(f)}: {why}")
    return 3 if missed else 0


if __name__ == "__main__":
    sys.exit(main())
