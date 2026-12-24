#!/usr/bin/env python3
"""Check installed package versions against OSV, list newer releases, and say
whether the newest release of each vulnerable package solves the finding.

Usage: scan-deps.py <repo> [--only NAME] [--skip PREFIX]... [--out FILE]
       scan-deps.py --tsv FILE [--out FILE]   (ecosystem, name, version, source)
Read-only. Sends public package names and versions only.
Exit 0 when every lookup worked, 3 when some are NOT CHECKED, 2 on bad input.
"""
import argparse, json, os, re, subprocess, sys, time, urllib.error, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor

DEADLINE = time.time() + 100
RANK = {"MALICIOUS": 0, "CRITICAL": 1, "HIGH": 2, "MODERATE": 3, "MEDIUM": 3, "LOW": 4}
REGISTRIES = ("npm", "Packagist", "PyPI", "RubyGems")


def fetch(url, body=None):
    data = json.dumps(body).encode() if body is not None else None
    error = None
    for attempt in range(5):
        if time.time() > DEADLINE:
            break
        try:
            req = urllib.request.Request(url, data, {"Content-Type": "application/json", "User-Agent": "dependency-scan"})
            with urllib.request.urlopen(req, timeout=12) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            error = e
            if e.code in (400, 401, 403, 404):
                break
        except Exception as e:
            error = e
        time.sleep(0.5 * (attempt + 1))
    raise RuntimeError(str(error or "time limit reached"))


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def split_spec(spec):
    at = spec.rfind("@")
    return (spec[:at], spec[at + 1:]) if at > 0 else (spec, "")


def from_pnpm(text):
    inside = False
    for line in text.splitlines():
        if re.match(r"\S", line):
            inside = line.startswith("packages:")
        elif inside:
            m = re.match(r"  '?/?([^'\s].*?)'?:(?: \{\})?$", line)
            if m and not line.startswith("   "):
                name, version = split_spec(m.group(1).split("(")[0])
                yield name, version, ""


def from_yarn(text):
    for block in re.split(r"\n\n+", text):
        head = next((l for l in block.splitlines() if l and not l.startswith(("#", " "))), "")
        version = re.search(r'^  version:? "?([^"\n]+)"?', block, re.M)
        if not version or head.startswith("__metadata"):
            continue
        first = head.rstrip(":").split(",")[0].strip().strip('"')
        berry = re.search(r'^  resolution: "(.+)@(npm|workspace|patch|file|link|portal|https?|git)[^"]*"', block, re.M)
        if berry:
            if berry.group(2) in ("workspace", "link", "portal", "file"):
                continue
            name = berry.group(1)
        else:
            alias = re.match(r".+@npm:(.+)", first)
            name = split_spec(alias.group(1) if alias else first)[0]
        resolved = re.search(r'^  resolved "([^"]+)"', block, re.M)
        yield name, version.group(1), resolved.group(1) if resolved else ""


def from_npm(text):
    for path, p in json.loads(text).get("packages", {}).items():
        if "node_modules/" in path and not p.get("link"):
            yield p.get("name") or path.split("node_modules/")[-1], p.get("version", ""), p.get("resolved", "")


def private_scopes(repo):
    scopes = set()
    for rc in (os.path.join(repo, ".npmrc"), os.path.expanduser("~/.npmrc")):
        if os.path.exists(rc):
            for scope, url in re.findall(r"^(@[^:\s]+):registry\s*=\s*(\S+)", read(rc), re.M):
                if "registry.npmjs.org" not in url:
                    scopes.add(scope + "/")
    remote = subprocess.run(["git", "-C", repo, "remote", "get-url", "origin"], capture_output=True, text=True).stdout
    owner = re.search(r"[:/]([^/:]+)/[^/]+$", remote.strip())
    if owner:
        scopes |= {f"@{owner.group(1).lower()}/", f"{owner.group(1).lower()}/"}
    return scopes


def collect(repo, skip):
    items, private, odd, files = {}, set(), set(), []
    skip = tuple(s.lower() for s in private_scopes(repo) | set(skip))
    public = ("https://registry.npmjs.org/", "https://registry.yarnpkg.com/")

    def add(eco, name, version, direct, dev, is_private=False):
        if is_private or name.lower().startswith(skip):
            private.add(name)
        elif not re.match(r"v?\d", version):
            odd.add(f"{name} {version}")
        else:
            items[(eco, name, version)] = {"direct": direct, "dev": dev}

    manifest = os.path.join(repo, "package.json")
    if os.path.exists(manifest):
        pkg = json.loads(read(manifest))
        prod = set(pkg.get("dependencies", {})) | set(pkg.get("optionalDependencies", {}))
        dev = set(pkg.get("devDependencies", {}))
        for file, parse in (("pnpm-lock.yaml", from_pnpm), ("yarn.lock", from_yarn), ("package-lock.json", from_npm)):
            path = os.path.join(repo, file)
            if os.path.exists(path):
                files.append(file)
                for name, version, url in parse(read(path)):
                    add("npm", name, version, name in prod | dev, name in dev, bool(url) and not url.startswith(public))
    path = os.path.join(repo, "composer.lock")
    if os.path.exists(path):
        files.append("composer.lock")
        lock = json.loads(read(path))
        man = json.loads(read(os.path.join(repo, "composer.json")))
        direct = set(man.get("require", {})) | set(man.get("require-dev", {}))
        for key, dev in (("packages", False), ("packages-dev", True)):
            for p in lock.get(key) or []:
                add("Packagist", p["name"], p["version"], p["name"] in direct, dev, "packagist.org" not in p.get("notification-url", ""))
    return items, private, odd, files


def key(version):
    return [int(x) for x in re.findall(r"\d+", version.split("-")[0].split("+")[0])[:4]]


def fixed_version(vuln, eco, name, installed):
    found = []
    for a in vuln.get("affected", []):
        p = a.get("package", {})
        if p.get("name", "").lower() == name.lower() and p.get("ecosystem", "").split(":")[0] == eco.split(":")[0]:
            if eco.count(":") and p["ecosystem"] != eco:
                continue
            for r in a.get("ranges", []):
                found += [e["fixed"] for e in r.get("events", []) if "fixed" in e and r.get("type") != "GIT"]
    if eco.count(":"):
        return ", ".join(sorted(set(found)))
    return min((f for f in found if key(f) >= key(installed)), key=key, default="")


def distro_severity(vuln):
    entries = (vuln.get("severity") or []) + [s for a in vuln.get("affected", []) for s in a.get("severity") or []]
    return next((s["score"] for s in entries if s.get("type") == "Ubuntu"), "UNKNOWN")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("repo", nargs="?")
    ap.add_argument("--tsv")
    ap.add_argument("--skip", action="append", default=[])
    ap.add_argument("--only")
    ap.add_argument("--out")
    a = ap.parse_args()
    failed, manual = [], 0
    if a.tsv:
        items, private, odd, files = {}, set(), set(), [a.tsv]
        for line in read(a.tsv).splitlines():
            eco, name, version, source, *_ = line.split("\t") + [""] * 4
            if eco == "-":
                manual += 1
            elif name:
                items.setdefault((eco, name, version), {"direct": False, "dev": False, "where": []})["where"].append(source)
    elif a.repo and os.path.isdir(a.repo):
        items, private, odd, files = collect(a.repo, a.skip)
    else:
        ap.error("give a repo folder or --tsv FILE")
    if a.only:
        items = {k: v for k, v in items.items() if k[1].lower() == a.only.lower()}
        manual = 0
        if not items:
            hidden = a.only.lower() in {p.lower() for p in private}
            print(f"{a.only} is {'private, so it was not looked up' if hidden else 'not installed according to ' + (', '.join(files) or 'any lockfile here')}.", file=sys.stderr)
            return 2
    if not files or (not items and not manual):
        print("No supported lockfile with packages found.", file=sys.stderr)
        return 2

    keys = sorted(items)
    hits = []

    def query(chunk):
        todo = [(k, None) for k in chunk]
        out = []
        while todo:
            body = {"queries": [{"package": {"ecosystem": k[0], "name": k[1]}, "version": k[2], **({"page_token": t} if t else {})} for k, t in todo]}
            res, nxt = fetch("https://api.osv.dev/v1/querybatch", body)["results"], []
            for (k, _), r in zip(todo, res):
                out += [(k, v["id"]) for v in r.get("vulns", [])]
                if r.get("next_page_token"):
                    nxt.append((k, r["next_page_token"]))
            todo = nxt
        return out

    def detail(vid):
        return fetch("https://api.osv.dev/v1/vulns/" + urllib.parse.quote(vid))

    def latest(k):
        if k[0] == "npm":
            d = fetch("https://registry.npmjs.org/" + k[1].replace("/", "%2F") + "/latest")
            return d["version"]
        if k[0] == "PyPI":
            return fetch(f"https://pypi.org/pypi/{urllib.parse.quote(k[1])}/json")["info"]["version"]
        if k[0] == "RubyGems":
            version = fetch(f"https://rubygems.org/api/v1/versions/{urllib.parse.quote(k[1])}/latest.json")["version"]
            if version == "unknown":
                raise RuntimeError("not on rubygems.org")
            return version
        versions = fetch(f"https://repo.packagist.org/p2/{k[1]}.json")["packages"][k[1]]
        return next((v["version"] for v in versions if re.fullmatch(r"v?[\d.]+", v["version"])), versions[0]["version"])

    def settle(pool, fn, args, label):
        jobs = [(x, pool.submit(fn, x)) for x in args]
        done = {}
        for x, job in jobs:
            try:
                done[x if not isinstance(x, list) else id(x)] = job.result()
            except Exception as e:
                failed.append((label(x), str(e)))
        return done

    with ThreadPoolExecutor(12) as pool:
        chunks = [keys[i:i + 250] for i in range(0, len(keys), 250)]
        direct = [k for k in keys if items[k]["direct"] or (a.only and k[0] in REGISTRIES)]
        for part in settle(pool, query, chunks, lambda c: f"CVE lookup for {len(c)} packages, {c[0][1]} to {c[-1][1]}").values():
            hits += part
        details = settle(pool, detail, sorted({v for _, v in hits}), lambda v: f"details of {v}")
        news = settle(pool, latest, direct, lambda k: f"latest version of {k[1]}")
        extra = sorted({k for k, _ in hits if k[0] in REGISTRIES} - set(direct))
        newest = {**news, **settle(pool, latest, extra, lambda k: f"latest version of {k[1]}")}
        targets = sorted({(k[0], k[1], newest[k]) for k, _ in hits if k in newest})
        left, looked_up = {}, set()
        chunks = [targets[i:i + 250] for i in range(0, len(targets), 250)]
        answers = settle(pool, query, chunks, lambda c: f"CVE lookup for the newest version of {len(c)} packages")
        for chunk in chunks:
            if id(chunk) in answers:
                looked_up |= set(chunk)
                for k, vid in answers[id(chunk)]:
                    left.setdefault(k, set()).add(vid)

    def solved(k, vid):
        target = (k[0], k[1], newest.get(k))
        if target not in looked_up:
            return "UNKNOWN"
        return "YES" if key(newest[k]) > key(k[2]) and vid not in left.get(target, ()) else "NO"

    def solved_line(found):
        n = {s: sum(v["solved_in_newest"] == s for v in found) for s in ("YES", "NO", "UNKNOWN")}
        return f"newest versions solve {n['YES']} of {len(found)}" + (f", {n['NO']} not solved" if n["NO"] else "") + (f", {n['UNKNOWN']} unknown" if n["UNKNOWN"] else "")

    vulns = []
    for k, vid in hits:
        v = details.get(vid, {})
        if v.get("withdrawn"):
            continue
        sev = "MALICIOUS" if vid.startswith("MAL-") else str((v.get("database_specific") or {}).get("severity") or distro_severity(v)).upper()
        cves = [x for x in [vid] + (v.get("aliases") or []) + (v.get("upstream") or []) if x.startswith("CVE-")]
        vulns.append({"severity": sev, "package": k[1], "ecosystem": k[0], "installed": k[2], "fixed": fixed_version(v, k[0], k[1], k[2]),
                      "newest": newest.get(k, ""), "solved_in_newest": solved(k, vid), "newest_total": len(left.get((k[0], k[1], newest.get(k)), ())),
                      "id": vid, "cve": sorted(set(cves)), **items[k], "summary": v.get("summary") or (v.get("details") or "")[:120],
                      "url": f"https://osv.dev/vulnerability/{vid}"})
    vulns.sort(key=lambda v: (RANK.get(v["severity"], 5), not v["direct"], v["package"]))
    outdated = [{"package": k[1], "installed": k[2], "latest": n, "dev": items[k]["dev"], "major": key(k[2])[:1] != key(n)[:1]}
                for k, n in sorted(news.items()) if key(n) > key(k[2])]
    result = {"sources": files, "checked": len(items), "vulnerabilities": vulns, "outdated": outdated, "needs_web_check": manual,
              "private_skipped": sorted(private), "not_a_release": sorted(odd), "not_checked": failed}
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=1)

    print(f"Read: {', '.join(files)}\nPackages looked up: {len(items)}\nVulnerabilities: {len(vulns)} in {len({v['package'] for v in vulns})} packages{' (INCOMPLETE, see NOT CHECKED)' if failed else ''}")
    if vulns:
        print(f"Solved by upgrading: {solved_line(vulns)}")
    places = {}
    for v in vulns:
        for place in v.get("where", []):
            places.setdefault(place, []).append(v)
    for place, found in sorted(places.items(), key=lambda x: RANK.get(x[1][0]["severity"], 5)):
        print(f"  {place}: {len(found)}, worst {found[0]['severity']}, in {', '.join(sorted({v['package'] for v in found}))}; {solved_line(found)}")
    for v in [] if places else vulns[:60]:
        where = ("direct" if v["direct"] else "transitive") + (", dev" if v["dev"] else "")
        print(f"  {v['severity']:<9} {v['package']} {v['installed']} -> {v['fixed'] or 'no fix listed'} | newest {v['newest'] or '?'} solves it: {v['solved_in_newest']} | {', '.join(v['cve']) or v['id']} | {where} | {' '.join(v['summary'].split())[:90]}")
    if len(vulns) > 60 and not places:
        print(f"  ... {len(vulns) - 60} more in --out")
    if a.only:
        for o in outdated:
            print(f"  newer: {o['package']} {o['installed']} -> {o['latest']}")
    print(f"{'Installed versions' if a.only else 'Direct packages'} with a newer version: {len(outdated)}, {sum(o['major'] for o in outdated)} of them major")
    if manual:
        print(f"Needs a web check, OSV has no data for them: {manual}")
    print(f"Private, not sent anywhere: {len(private)}\nNot a normal release, check by hand: {len(odd)}")
    print(f"NOT CHECKED: {len(failed)}")
    for what, why in failed[:15]:
        print(f"  {what}: {why}")
    return 3 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
