# mcp-config-audit

Check your AI assistant's MCP server configs for leaked keys and risky settings before they bite you.

MCP servers give AI apps, coding assistants and editors real access to your files, accounts and systems. The config files that start them are easy to get wrong: API keys pasted in plain text, packages that silently update to whatever was published last night, servers reached over plain HTTP, Docker containers with full host access. This tool reads those configs and tells you what to fix.

```bash
curl -O https://raw.githubusercontent.com/goutham-valugula/mcp-config-audit/main/mcp_config_audit.py
python3 mcp_config_audit.py            # checks the usual config locations on this machine
python3 mcp_config_audit.py --scan .   # checks every MCP config inside a project or repo
```

One Python file, standard library only. It **never starts a server, never sends anything anywhere,** and masks every secret it reports.

## What it finds

| Rule | Severity | Example |
|---|---|---|
| `hardcoded-secret` | high | `"GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_..."` in `env` or `headers` |
| `secret-in-args` / `secret-in-url` | high | A key passed as a command-line argument or `?api_key=` in a URL |
| `plain-http` | high | Remote server at `http://` on anything other than localhost |
| `runs-as-root` | high | `"command": "sudo"` |
| `download-and-run` | high | `curl ... \| sh` in the launch command |
| `docker-privileged`, `docker-socket`, `docker-root-mount` | high | `--privileged`, mounting `/var/run/docker.sock` or `/` |
| `unpinned-package` | medium | `npx -y some-server` or `@latest`, `uvx some-server` without `==version` |
| `unpinned-image` | medium | `docker run ghcr.io/org/server` with no tag, or `:latest` |
| `broad-filesystem` | medium | File access to `/`, `~` or the whole home folder |
| `shell-wrapper` | medium | `bash -c "..."` instead of calling the server directly |
| `docker-host-network` | medium | `--network host` |
| `file-permissions` | medium | A config holding a secret is readable by other users |
| `remote-server` | info | Reminder of which third parties see your assistant's requests |

Secrets are recognised two ways: by name (`TOKEN`, `API_KEY`, `SECRET`, `PASSWORD`, ...) with a literal value, and by shape (GitHub, GitLab, Slack, AWS, Google, Stripe and AI provider keys, private keys, bearer tokens, passwords inside URLs). References such as `${GITHUB_TOKEN}`, `${env:API_KEY}`, `${input:token}` and placeholders like `<your-token>` are not flagged.

## Example

```text
$ python3 mcp_config_audit.py examples/risky-config.json

4 server(s) in 1 file(s). Findings: 2 high, 3 medium, 0 low, 1 info

| Severity | Server     | Finding                                                         |
|----------|------------|-----------------------------------------------------------------|
| high     | github     | env.GITHUB_PERSONAL_ACCESS_TOKEN holds a literal GitHub token (ghp_…(40 chars)) |
| high     | team-tools | Remote server over plain HTTP (tools.internal.example)          |
| medium   | fetch      | uvx runs 'mcp-server-fetch' without a fixed version             |
| medium   | github     | npx runs '@modelcontextprotocol/server-github' without a fixed version |
| medium   | github     | Config file holding a secret is readable by other users         |
| info     | team-tools | Remote server at tools.internal.example                         |
```

Each finding also carries a one-line fix.

## Config files it understands

Pass any file or folder. With no arguments it looks in these common places (apps move them between versions, so `--scan` or an explicit path is the surest):

- Claude Desktop: `claude_desktop_config.json` (macOS, Windows and Linux locations)
- Claude Code: `~/.claude.json` (user and per-project servers) and a project's `.mcp.json`
- Cursor: `~/.cursor/mcp.json` and `.cursor/mcp.json`
- VS Code: `.vscode/mcp.json` and the `mcp.servers` block of `settings.json` (comments allowed)
- Windsurf: `~/.codeium/windsurf/mcp_config.json`

`--scan DIR` finds these file names under a folder and skips `.git`, `node_modules` and virtual environments.

## Use it in CI

Teams increasingly commit `.mcp.json` and `.vscode/mcp.json` so everyone gets the same tools, which also means one pasted key reaches the whole repository. [examples/github-code-scanning.yml](examples/github-code-scanning.yml) scans each push, shows findings in GitHub's Security tab via SARIF, and fails the build on anything high.

```
--format markdown|json|sarif
--fail-on high|medium|low|info     exit 1 if any finding is at or above this severity
--scan DIR                         repeatable
```

## What it doesn't do

- It doesn't judge whether a server's own code is safe. A pinned version of a malicious package is still malicious; pinning means it can't change without you noticing.
- It doesn't connect to servers or read tool descriptions, so it can't spot prompt injection hidden in them.
- Pattern matching can miss secrets with no recognisable name or shape. Treat a clean report as "nothing obvious", not "certified".

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT
