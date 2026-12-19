# mcp-config-audit: security checker for MCP server configs

<p align="center">
  <img src="assets/banner.svg" alt="mcp-config-audit: find leaked API keys, unpinned packages and risky settings in AI assistant MCP server configs" width="100%">
</p>

<p align="center">
  <strong>Check your AI tools' MCP configs before they leak a key.</strong><br>
  A free scanner for the Model Context Protocol (MCP) config files used by AI desktop apps, coding assistants and editors. It finds hardcoded secrets, auto-updating packages, plain-HTTP servers and risky Docker flags, and tells you how to fix each one. It reads your config files locally and never connects to your servers or sends data anywhere.
</p>

<p align="center">
  <a href="https://github.com/goutham-valugula/mcp-config-audit/actions/workflows/test.yml"><img alt="Tests" src="https://img.shields.io/github/actions/workflow/status/goutham-valugula/mcp-config-audit/test.yml?branch=main&style=for-the-badge&label=tests"></a>
  <img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-bca2ff?style=for-the-badge">
  <img alt="Zero dependencies" src="https://img.shields.io/badge/dependencies-zero-61d6c2?style=for-the-badge">
  <img alt="SARIF output" src="https://img.shields.io/badge/output-SARIF-ff748d?style=for-the-badge">
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/license-MIT-ffbd69?style=for-the-badge"></a>
  <a href="https://github.com/goutham-valugula/mcp-config-audit/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/goutham-valugula/mcp-config-audit?style=for-the-badge&color=7b61ff"></a>
</p>

<p align="center">
  <a href="https://goutham-valugula.github.io/mcp-config-audit/"><strong>Website</strong></a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-it-finds">What it finds</a> ·
  <a href="#use-it-in-ci">Use it in CI</a> ·
  <a href="#faq">FAQ</a>
</p>

---

## Why this exists

MCP servers are how AI assistants get real powers: reading your files, opening pull requests, querying databases, posting to Slack. Setting one up usually means copying a JSON snippet from a README into a config file. That snippet is easy to get wrong:

- 🔑 an **API key pasted in plain text**, sitting in a file other programs can read, or committed to git
- 📦 `npx -y some-server` that **runs whatever version was published last night**, every time your editor starts
- 🌐 a remote server over **plain `http://`**, so your assistant's requests and tokens travel unencrypted
- 🐳 a Docker container with **`--privileged` or the Docker socket**, which is the same as handing over your machine
- 📂 a file server pointed at **`/` or your whole home folder** when it only needed one project

## Privacy by design

**100% Local Scanning • Zero Network Calls • Open Source**

The scanner reads MCP configuration files directly from disk. It never contacts your AI assistants or MCP servers, runs commands from the files, or uploads your data. It uses only Python’s standard library.

For example, it can flag a hardcoded API key or a plain HTTP URL just by reading the text. It never tests the key or opens the URL.

## Quick start

```bash
curl -O https://raw.githubusercontent.com/goutham-valugula/mcp-config-audit/main/mcp_config_audit.py

python3 mcp_config_audit.py            # checks the usual config locations on this machine
python3 mcp_config_audit.py --scan .   # checks every MCP config inside a project or repo
```

One Python file, standard library only. Secrets are **masked** in every report.

## What you get

```text
$ python3 mcp_config_audit.py examples/risky-config.json

4 server(s) in 1 file(s). Findings: 2 high, 3 medium, 0 low, 1 info

| Severity | Server     | Finding                                                                 |
|----------|------------|-------------------------------------------------------------------------|
| high     | github     | env.GITHUB_PERSONAL_ACCESS_TOKEN holds a literal GitHub token (ghp_…(40 chars)) |
| high     | team-tools | Remote server over plain HTTP (tools.internal.example)                  |
| medium   | fetch      | uvx runs 'mcp-server-fetch' without a fixed version                     |
| medium   | github     | npx runs '@modelcontextprotocol/server-github' without a fixed version  |
| medium   | github     | Config file holding a secret is readable by other users                 |
| info     | team-tools | Remote server at tools.internal.example                                 |
```

Every finding also carries a one-line fix, such as *"Pin an exact version, e.g. @modelcontextprotocol/server-github@1.2.3, and update deliberately"*.

## What it finds

| Rule | Severity | What it means |
|---|---|---|
| `hardcoded-secret` | 🔴 high | A real-looking key or password in `env` or `headers` |
| `secret-in-args` · `secret-in-url` | 🔴 high | A key passed on the command line or as `?api_key=` in a URL |
| `plain-http` | 🔴 high | A remote server at `http://` on anything other than localhost |
| `runs-as-root` | 🔴 high | The server is started with `sudo` |
| `download-and-run` | 🔴 high | The launch command downloads and runs a script (`curl … \| sh`) |
| `docker-privileged` · `docker-socket` · `docker-root-mount` | 🔴 high | Container flags that give away the host |
| `unpinned-package` | 🟠 medium | `npx`, `uvx` or `pipx` without an exact version, or `@latest` |
| `unpinned-image` | 🟠 medium | A Docker image with no tag, or `:latest` |
| `broad-filesystem` | 🟠 medium | File access to `/`, `~` or the whole home folder |
| `shell-wrapper` | 🟠 medium | The server is launched through `bash -c "…"` |
| `docker-host-network` | 🟠 medium | `--network host` |
| `file-permissions` | 🟠 medium | A config holding a secret is readable by other users |
| `remote-server` | 🔵 info | A reminder of which third parties see your assistant's requests |

Secrets are recognised two ways: by **name** (`TOKEN`, `API_KEY`, `SECRET`, `PASSWORD` …) with a literal value, and by **shape** (GitHub, GitLab, Slack, AWS, Google, Stripe and AI provider keys, private keys, bearer tokens, passwords inside URLs). Safe references like `${GITHUB_TOKEN}`, `${env:API_KEY}`, `${input:token}` and placeholders like `<your-token>` are left alone.

## Config files it understands

Point it at any file or folder. With no arguments it looks in the usual places (apps move these between versions, so `--scan` or an explicit path is the surest):

| App | Files |
|---|---|
| Claude Desktop | `claude_desktop_config.json` on macOS, Windows and Linux |
| Claude Code | `~/.claude.json` (user and per-project servers), a project's `.mcp.json` |
| Cursor | `~/.cursor/mcp.json`, `.cursor/mcp.json` |
| VS Code | `.vscode/mcp.json`, and the `mcp.servers` block of `settings.json` (comments allowed) |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` |

`--scan DIR` finds these file names under a folder and skips `.git`, `node_modules` and virtual environments.

## Use it in CI

Teams increasingly commit `.mcp.json` and `.vscode/mcp.json` so everyone shares the same tools, which means one pasted key reaches the whole repository. [examples/github-code-scanning.yml](examples/github-code-scanning.yml) scans every push, shows findings in GitHub's **Security** tab using SARIF, and fails the build on anything high.

```
--format markdown|json|sarif
--fail-on high|medium|low|info     exit 1 if any finding is at or above this severity
--scan DIR                         repeatable
```

## FAQ

**Does it run or connect to my MCP servers?**
No. It only reads config files. Nothing is started, installed or sent anywhere.

**Does a clean report mean I'm safe?**
It means nothing obvious is wrong with *how* your servers are set up. It can't tell whether a server's own code is trustworthy, and it doesn't read tool descriptions for prompt injection. Pinning versions means a server can't change without you noticing, which is the point.

**It flagged my key. What now?**
Move the key into your system keychain or a secrets manager and reference it as an environment variable. If the file was ever shared, synced or committed, rotate the key too.

**Can it miss secrets?**
Yes. Pattern matching can't spot a secret with no recognisable name or shape, so treat it as a fast first check, not a certificate.

## Run the tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT. Free for personal and commercial use.

---

<p align="center">Built by <a href="https://github.com/goutham-valugula">Gautix</a> · If it caught something for you, a ⭐ helps others find it.</p>
