# Infra reference

Default tools, always reported even when missing: OpenSSH, OpenSSL, GnuPG, curl, git, sudo, bash, zsh, Python, Node.js, PHP, Docker, nginx, and the operating system.

One tool can have several copies. Report each path. The first on `PATH` is the one used by default.

| System | Where the truth is | Trap |
| --- | --- | --- |
| macOS | Apple security releases for the system and `/usr/bin` tools. Homebrew for `/opt/homebrew` or `/usr/local`. | Apple's `openssl` is LibreSSL, and Apple patches its tools without a new upstream version. Only a macOS update changes them. |
| Ubuntu | `ubuntu.com/security/<CVE>` and Ubuntu notices | Fixes are backported. `9.6p1-3ubuntu13.5` can be patched while upstream 9.6 is listed as vulnerable. |
| Debian | `security-tracker.debian.org` | Backported, as above. |
| RHEL family | Red Hat CVE pages and errata | Backported, as above. |
| Alpine | `security.alpinelinux.org` | The branch matters, such as v3.20. |
| Windows | Microsoft Security Update Guide, by build number | The build and installed updates decide it, not the edition name. |

Pending updates, read-only: macOS `softwareupdate -l` and `brew outdated`, Ubuntu and Debian `apt list --upgradable`, RHEL family `dnf check-update`, Alpine `apk version -l '<'`.

What would a fresh install of a pipx tool bring? This downloads packages to read them but installs nothing. Scan the result to get the CVE count after the upgrade:

```bash
py=$(~/.local/pipx/venvs/<tool>/bin/python -c 'import sys; print("%d.%d" % sys.version_info[:2])')
~/.local/pipx/shared/bin/python -m pip install --dry-run --ignore-installed --only-binary :all: \
  --python-version "$py" --target <scratch>/none --quiet --report <scratch>/fresh.json '<main package from pipx_metadata.json>'
jq -r '.install[].metadata | "PyPI\t\(.name)\t\(.version)\tfresh-<tool>"' <scratch>/fresh.json > <scratch>/fresh.tsv
python3 -I scripts/scan-deps.py --tsv <scratch>/fresh.tsv
```

Recommend `pipx reinstall <tool>`, because `pipx upgrade <tool>` can leave old libraries in place.

Windows inventory, in PowerShell:

```powershell
Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber
Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 10 HotFixID, InstalledOn
foreach ($t in 'ssh','openssl','gpg','curl','git','python','node','php','docker','nginx') {
  Get-Command $t -All -ErrorAction SilentlyContinue | Select-Object Name, Version, Source
}
winget upgrade
```

In the repo, also read `FROM` lines in Dockerfiles, `image:` in compose files, builder images in CI files, and `.terraform.lock.hcl`. A tag such as `latest` hides the real version, so report it as a finding.
