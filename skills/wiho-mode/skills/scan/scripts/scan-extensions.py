#!/usr/bin/env python3
"""Check installed VS Code family extensions.

Usage: scan-extensions.py [--only ID] [--dir FOLDER]... [--out FILE]
Read-only. Sends only the ids of extensions that came from a public store.
Exit 0 when every check worked, 3 when some are NOT CHECKED, 2 on bad input.
"""
import argparse, glob, json, os, re, subprocess, sys, tempfile, time, urllib.request

HOMES = ("~/.vscode/extensions", "~/.vscode-insiders/extensions", "~/.cursor/extensions", "~/.windsurf/extensions", "~/.vscode-server/extensions", "~/.vscode-oss/extensions")
STORE = "https://marketplace.visualstudio.com/_apis/public/gallery/extensionquery?api-version=7.1-preview.1"
REMOVED = "https://raw.githubusercontent.com/microsoft/vsmarketplace/main/RemovedPackages.md"


def fetch(url, body=None):
    error = None
    for attempt in range(3):
        try:
            head = {"Content-Type": "application/json", "Accept": "application/json;api-version=7.1-preview.1" if body else "*/*", "User-Agent": "dependency-scan"}
            with urllib.request.urlopen(urllib.request.Request(url, json.dumps(body).encode() if body else None, head), timeout=12) as r:
                return r.read().decode("utf-8", "replace")
        except Exception as e:
            error = e
            time.sleep(1 + attempt)
    raise RuntimeError(str(error))


def repo_of(m):
    r = m.get("repository") or ""
    hit = re.search(r"github\.com[:/]([\w.-]+)/([\w.-]+)", r.get("url", "") if isinstance(r, dict) else str(r))
    return f"{hit.group(1)}/{re.sub(r'[.]git$', '', hit.group(2))}" if hit else ""


def github(path):
    try:
        p = subprocess.run(["gh", "api", path], capture_output=True, text=True, timeout=25)
        if p.returncode == 0:
            return json.loads(p.stdout)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    return json.loads(fetch("https://api.github.com/" + path))


def key(v):
    return [int(x) for x in re.findall(r"\d+", v)[:4]]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only")
    ap.add_argument("--dir", action="append")
    ap.add_argument("--out")
    a = ap.parse_args()
    found, failed = [], []
    for root in a.dir or [os.path.expanduser(h) for h in HOMES]:
        source = {}
        try:
            for e in json.load(open(os.path.join(root, "extensions.json"), encoding="utf-8")):
                source[os.path.basename((e.get("location") or {}).get("path") or e.get("relativeLocation", ""))] = (e.get("metadata") or {}).get("source", "")
        except (OSError, ValueError):
            pass
        for manifest in sorted(glob.glob(os.path.join(glob.escape(root), "*", "package.json"))):
            folder = os.path.dirname(manifest)
            try:
                m = json.load(open(manifest, encoding="utf-8-sig"))
                ident = f"{m['publisher']}.{m['name']}"
            except (OSError, ValueError, KeyError) as e:
                failed.append(f"{folder}: manifest unreadable, {e}")
                continue
            if a.only and a.only.lower() not in ident.lower():
                continue
            name = os.path.basename(folder)
            events = m.get("activationEvents") or []
            found.append({"id": ident, "version": m.get("version", "?"), "folder": folder, "active": not source or name in source,
                          "source": source.get(name, ""), "starts_with_editor": "*" in events or "onStartupFinished" in events,
                          "repo": repo_of(m), "runs_code": bool(m.get("main") or m.get("browser")), "leads": []})
    if not found:
        print("No matching extension is installed.", file=sys.stderr)
        return 2

    ask = sorted({e["id"] for e in found if e["source"] != "vsix"})
    store = {}
    for i in range(0, len(ask), 50):
        part = ask[i:i + 50]
        try:
            res = json.loads(fetch(STORE, {"filters": [{"criteria": [{"filterType": 7, "value": x} for x in part], "pageSize": 100}], "flags": 784}))
            for x in res["results"][0]["extensions"]:
                pub = x["publisher"]
                stats = {s["statisticName"]: s["value"] for s in x.get("statistics", [])}
                stable = [v["version"] for v in x["versions"] if not any(p["key"].endswith("PreRelease") and p["value"] == "true" for p in v.get("properties", []))]
                store[f"{pub['publisherName']}.{x['extensionName']}".lower()] = {
                    "latest": (stable or [x["versions"][0]["version"]])[0], "only_prerelease_seen": not stable, "updated": x["lastUpdated"][:10],
                    "installs": int(stats.get("install", 0)), "verified": bool(pub.get("isDomainVerified")), "publisher": pub["displayName"]}
            for x in part:
                store.setdefault(x.lower(), None)
        except Exception as e:
            failed.append(f"Marketplace lookup for {len(part)} extensions: {e}")
    for low, s in store.items():
        if s and s["only_prerelease_seen"]:
            try:
                res = json.loads(fetch(STORE, {"filters": [{"criteria": [{"filterType": 7, "value": low}]}], "flags": 17}))
                s["latest"] = next(v["version"] for v in res["results"][0]["extensions"][0]["versions"]
                                   if not any(p["key"].endswith("PreRelease") and p["value"] == "true" for p in v.get("properties", [])))
                s["only_prerelease_seen"] = False
            except Exception as e:
                failed.append(f"{low}: latest stable version, {type(e).__name__}")
    try:
        text = fetch(REMOVED)
        removed = {}
        for line in text.splitlines():
            for ident in re.findall(r"[\w-]+\.[\w.-]+", line.split("|")[1] if line.count("|") > 2 else ""):
                removed[ident.lower()] = " ".join(line.split())[:160]
        if len(removed) < 20:
            raise RuntimeError("list format changed")
    except Exception as e:
        removed = {}
        failed.append(f"Microsoft's removed list: {e}")
    try:
        q = [{"package": {"ecosystem": "VSCode", "name": x}} for x in ask]
        res = json.loads(fetch("https://api.osv.dev/v1/querybatch", {"queries": q}))["results"]
        osv = {x.lower(): [v["id"] for v in r.get("vulns", [])] for x, r in zip(ask, res)}
    except Exception as e:
        osv = {}
        failed.append(f"OSV lookup: {e}")

    scanner = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scan-repo.py")

    def read_code(e):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "o.json")
            try:
                subprocess.run([sys.executable, "-I", scanner, e["folder"], "--untrusted", "--out", out], capture_output=True, timeout=90,
                               env={**os.environ, "SCAN_MAX_MB": "40"})
                r = json.load(open(out, encoding="utf-8"))
                e["leads"] = [l for l in r["leads"] if l["level"] == "HIGH"]
                failed.extend(f"{e['id']}: {f}, {why}" for f, why in r["not_checked"].items())
            except Exception as err:
                failed.append(f"{e['id']}: code not read, {type(err).__name__}")

    def security(e):
        e["advisories"], e["security_notes"], e["notes_read"] = [], [], False
        if e["source"] == "vsix":
            return
        s = store.get(e["id"].lower())
        newest = s["latest"] if s else ""
        if e["repo"]:
            try:
                for adv in github(f"repos/{e['repo']}/security-advisories?per_page=100"):
                    for v in adv.get("vulnerabilities") or []:
                        name = ((v.get("package") or {}).get("name") or "").lower()
                        fix = v.get("patched_versions") or ""
                        if name not in (e["id"].lower(), e["id"].split(".", 1)[1].lower()):
                            continue
                        if fix and key(e["version"]) >= key(fix):
                            continue
                        e["advisories"].append({"id": adv.get("cve_id") or adv["ghsa_id"], "severity": adv.get("severity"), "range": v.get("vulnerable_version_range"),
                                                "fixed": fix, "solved_in_newest": "YES" if fix and newest and key(newest) >= key(fix) else "NO" if newest and not fix else "UNKNOWN", "url": adv["html_url"]})
            except Exception as err:
                failed.append(f"{e['id']}: advisories in its repo, {err}")
        if newest and key(newest) > key(e["version"]):
            pub, name = e["id"].split(".", 1)
            base = f"https://{pub.lower()}.gallery.vsassets.io/_apis/public/gallery/publisher/{pub}/extension/{name}/{newest}/assetbyname/Microsoft.VisualStudio.Services.Content.Changelog"
            for url in (base, base + f"?targetPlatform={sys.platform}-{'arm64' if os.uname().machine in ('arm64', 'aarch64') else 'x64'}"):
                try:
                    text = fetch(url)
                except Exception:
                    continue
                old = re.search(r"^.*(?<![\d.])" + re.escape(e["version"]) + r"(?![\d.]).*$", text, re.M)
                e["notes_read"] = bool(old)
                if old:
                    e["security_notes"] = [" ".join(l.split())[:200] for l in text[:old.start()].splitlines() if re.search(r"\bCVE-|\bGHSA-|securit|vulnerab|\bXSS\b|injection", l, re.I)]
                break

    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(3) as pool:
        list(pool.map(read_code, found))
        list(pool.map(security, found))

    print(f"Extensions: {len(found)}, {sum(e['runs_code'] for e in found)} run code")
    for e in found:
        s, low = store.get(e["id"].lower(), "?"), e["id"].lower()
        e["store"], e["osv"], e["flags"] = s if isinstance(s, dict) else None, osv.get(low, []), []
        flag = e["flags"].append
        if low in removed:
            flag("REMOVED BY MICROSOFT: " + removed[low])
        flag_ids = [v for v in e["osv"] if v.startswith("MAL-")]
        if flag_ids:
            flag("KNOWN MALICIOUS ENTRY, check its versions: " + ", ".join(flag_ids))
        elif e["osv"]:
            flag("advisories, check their versions: " + ", ".join(e["osv"][:6]))
        if e["source"] == "vsix":
            flag("installed from a file, not looked up")
        elif s is None:
            flag("not in the Marketplace now")
        elif isinstance(s, dict):
            if key(s["latest"]) > key(e["version"]) and not s["only_prerelease_seen"]:
                notes = f"{len(e['security_notes'])} security notes" if e["security_notes"] else "no security fix named in its changelog" if e["notes_read"] else "changelog does not cover this version, read the release notes"
                flag(f"newer: {s['latest']}, {notes}")
            if e["runs_code"] and not s["verified"] and s["installs"] < 100_000:
                flag(f"small unverified publisher, {s['installs']:,} installs")
            if e["runs_code"] and s["updated"] < f"{time.gmtime().tm_year - 2}-{time.strftime('%m-%d')}":
                flag(f"no update since {s['updated']}")
        for adv in e["advisories"]:
            flag(f"{adv['severity']} {adv['id']}, affected {adv['range']}, fixed {adv['fixed'] or 'no fix listed'}, solved in newest: {adv['solved_in_newest']}")
        if not e["active"]:
            flag("old copy left on disk")
    for e in sorted(found, key=lambda e: (not any(f[:5] in ("REMOV", "KNOWN") for f in e["flags"]), -len({l['what'] for l in e['leads']}), e["id"].lower())):
        whats = {}
        for l in e["leads"]:
            whats.setdefault(l["what"], []).append(l)
        if e["flags"] or whats:
            print(f"  {e['id']} {e['version']}{' [starts with editor]' if e['starts_with_editor'] else ''} | {'; '.join(e['flags']) or 'no flags'}")
            for what, ls in whats.items():
                print(f"      lead: {what} x{len(ls)}, {ls[0]['file'][:70]}:{ls[0]['line']} | {ls[0]['text'][:90]}")
    for e in found:
        for n in e["security_notes"][:6]:
            print(f"  {e['id']} newer version says: {n.encode('ascii', 'replace').decode()}")
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            json.dump({"extensions": found, "not_checked": failed}, f, indent=1)
    print(f"No flag and no lead: {sum(not e['flags'] and not e['leads'] for e in found)}")
    print(f"NOT CHECKED: {len(failed)}")
    for f in failed[:15]:
        print(f"  {f[:160]}")
    return 3 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
