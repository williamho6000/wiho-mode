# Trusted sources

When two sources disagree, the higher one wins.

1. **The vendor or project itself.** It knows what it patched.
   - Apple: `support.apple.com` security releases
   - Microsoft: `msrc.microsoft.com`
   - Ubuntu: `ubuntu.com/security`
   - Debian: `security-tracker.debian.org`
   - Red Hat: `access.redhat.com/security`
   - Alpine: `security.alpinelinux.org`
   - OpenSSH: `openssh.com/security.html`
   - OpenSSL: `openssl-library.org/news/vulnerabilities`
   - GnuPG: `gnupg.org` news
   - Node.js: `nodejs.org` security releases
   - A package: the security advisories and releases of its own GitHub repo
2. **Reviewed databases.** `github.com/advisories` (reviewed entries only) and `osv.dev`. Best for npm and Composer version ranges.
3. **Records.** `cve.org` for the official CVE entry, `nvd.nist.gov` for the score. NVD can be late or list too wide a range.
4. **Urgency.** The CISA Known Exploited Vulnerabilities list at `cisa.gov` shows what attackers use now. A match goes to the top of **Fix now**. No match does not mean unused.

For versions, use `registry.npmjs.org`, `packagist.org`, `formulae.brew.sh`, and official release notes. `endoflife.date` is a helpful index for support dates, so confirm a date on the vendor's page.

Blogs, news, forums, social posts, and AI summaries are leads only. Follow them to a source above, or mark the finding `NOT VERIFIED`.
