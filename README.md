# secably

Quick security checks from your terminal: TLS certificates, HTTP security
headers, DNS/email posture, and subdomain discovery. The everyday checks run
**locally on your machine, with no account and no rate limit**. Heavier scans
(full website vulnerability scan, port scan) use the
[Secably](https://secably.com) API with a Pro plan key.

```
pip install secably          # core checks (zero dependencies)
pip install "secably[dns]"   # adds MX/TXT/SPF/DMARC/DNSSEC via dnspython
```

## Usage

```bash
# TLS certificate + negotiated protocol, with a CI-friendly expiry gate
secably ssl example.com
secably ssl example.com --fail-if-expires 14

# Grade the HTTP security headers A to F (fail a build below B)
secably headers https://example.com
secably headers example.com --fail-below B

# DNS records + email spoofing posture (SPF / DMARC / DNSSEC)
secably dns example.com

# Passive subdomain discovery via Certificate Transparency (crt.sh)
secably subdomains example.com --resolve

# Hosted port / website vulnerability scan (needs a Pro plan API key)
secably scan example.com --type website
secably scan https://example.com --fail-on high   # exit 2 on any high or critical finding
```

Add `--json` to any command for machine-readable output, handy in pipelines.

### Docker

A container image is published to GitHub Container Registry:

```bash
docker run --rm ghcr.io/secably/secably-cli:latest ssl example.com
docker run --rm ghcr.io/secably/secably-cli:1.0.0 headers https://example.com --json
```

## Local vs. hosted

| Command | Where it runs | Account needed |
|---|---|---|
| `ssl`, `headers`, `dns`, `subdomains` | your machine | no |
| `scan` (website / port) | Secably API | API key (Pro plan) |

The local commands never touch Secably's servers, so there's no quota to hit.
The `scan` command runs deeper, server-side checks. It needs an API key from a
Pro or higher plan: create one at **https://secably.com/dashboard/api-keys/**
and pass it via `--api-key` or the `SECABLY_API_KEY` environment variable.
Without a plan you can run the same scans in the browser at
https://secably.com/tools/ (a few free scans a day).

## Use in CI

Both `ssl --fail-if-expires` and `headers --fail-below` exit non-zero on
failure, so they drop straight into a pipeline:

```yaml
- run: pipx run secably ssl your-domain.com --fail-if-expires 21
- run: pipx run secably headers https://your-domain.com --fail-below B
```

Hosted scans gate a build on severity: `--fail-on critical|high|medium|low`
exits with code 2 when any finding (web, DNS or TLS) is at or above that level.

```yaml
- run: pipx run secably scan https://staging.example.com --fail-on high
  env:
    SECABLY_API_KEY: ${{ secrets.SECABLY_API_KEY }}
```

On GitHub, the ready-made [Secably Scan Action](https://github.com/Secably/scan-action)
wraps the same scan and adds a job summary and outputs.

For always-on monitoring of certificate expiry, new subdomains and open ports
between deploys, Secably runs the same checks continuously and alerts you:
<https://secably.com/?utm_source=cli&utm_medium=github&utm_campaign=secably-cli>

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Check passed |
| `1` | Network or input error |
| `2` | A CI gate failed (`--fail-if-expires`, `--fail-below`, `--fail-on`) |
| `3` | Hosted scan needs a valid API key or the daily limit is reached |

## Releases

Releases are built by GitHub Actions and uploaded to
[PyPI](https://pypi.org/project/secably/) through Trusted Publishing, with
signed build attestations. Secably is operated by BuildTM LLC.

## License

MIT, see [LICENSE](LICENSE).
