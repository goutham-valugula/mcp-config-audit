#!/usr/bin/env python3
"""mcp-config-audit: find risky settings in MCP server configs before an AI agent runs them.

Reads the MCP config files of AI desktop apps, coding assistants and editors (or any file
or folder you point it at) and reports hardcoded secrets, unpinned packages that change
under you, plain-HTTP remote servers, over-privileged Docker flags, whole-disk file access
and shell wrappers. One file, Python 3.11+ standard library only. It never starts a server
and never sends anything anywhere.

    python3 mcp_config_audit.py                  # known config locations on this machine
    python3 mcp_config_audit.py --scan .         # every MCP config in a repo
    python3 mcp_config_audit.py --format sarif --scan . > mcp.sarif   # GitHub code scanning
    python3 mcp_config_audit.py --advisories index.json   # also flag servers with known vulnerabilities
"""
from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from pathlib import Path

__version__ = "1.1.0"
SEVERITY = ["info", "low", "medium", "high"]
CONFIG_NAMES = {"claude_desktop_config.json", "mcp.json", ".mcp.json", "mcp_config.json", "settings.json", ".claude.json"}

SECRET_KEY = re.compile(r"(?i)(token|secret|passw(or)?d|api[_-]?key|apikey|access[_-]?key|private[_-]?key|auth|credential|\bpat\b|_pat$|client[_-]?secret|session)")
SECRET_VALUE = [
    ("GitHub token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b")),
    ("GitLab token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    ("Slack token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b")),
    ("AWS access key", re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Stripe key", re.compile(r"\b[rs]k_live_[0-9A-Za-z]{20,}\b")),
    ("AI provider key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("Private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("Bearer token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{16,}")),
    ("Password in URL", re.compile(r"://[^/\s:@]+:[^/\s@]+@")),
]
ENV_REF = re.compile(r"^\s*(\$\{?[A-Za-z_][A-Za-z0-9_:-]*\}?|\$\{(env|input):[^}]+\}|%[A-Za-z_][A-Za-z0-9_]*%|<[^>]+>|)\s*$")
PLACEHOLDER = re.compile(r"(?i)^(your[_-]|xxx|changeme|placeholder|example|<|\*+$|\.\.\.|todo|replace)")


def default_locations(home: Path | None = None) -> list[Path]:
    """Common MCP config paths. Apps move these between versions; pass paths or --scan to be sure."""
    h = home or Path.home()
    appdata = Path(os.environ.get("APPDATA", h / "AppData" / "Roaming"))
    return [
        h / "Library/Application Support/Claude/claude_desktop_config.json",  # Claude Desktop, macOS
        appdata / "Claude/claude_desktop_config.json",                         # Claude Desktop, Windows
        h / ".config/Claude/claude_desktop_config.json",                       # Claude Desktop, Linux builds
        h / ".claude.json",                                                    # Claude Code, user and per-project
        Path(".mcp.json"),                                                     # Claude Code, project scope
        h / ".cursor/mcp.json", Path(".cursor/mcp.json"),                      # Cursor
        Path(".vscode/mcp.json"),                                              # VS Code, workspace
        h / ".codeium/windsurf/mcp_config.json",                               # Windsurf
    ]


def find_servers(data, prefix=""):
    """Yield (path_label, name, server_dict) from any known config shape."""
    if not isinstance(data, dict):
        return
    for key in ("mcpServers", "servers"):
        block = data.get(key)
        if isinstance(block, dict):
            for name, srv in block.items():
                if isinstance(srv, dict):
                    yield f"{prefix}{key}", name, srv
    mcp = data.get("mcp")
    if isinstance(mcp, dict):  # VS Code user settings.json: "mcp": {"servers": {...}}
        yield from find_servers(mcp, prefix + "mcp.")
    projects = data.get("projects")
    if isinstance(projects, dict):  # Claude Code ~/.claude.json: projects.<path>.mcpServers
        for proj, pdata in projects.items():
            yield from find_servers(pdata, f"{prefix}projects[{proj}].")


def mask(value: str) -> str:
    v = str(value)
    return v[:4] + "…" + f"({len(v)} chars)" if len(v) > 8 else "****"


def secret_in(value: str):
    for label, rx in SECRET_VALUE:
        if rx.search(value):
            return label
    return None


def is_literal_secret(key: str, value) -> bool:
    if not isinstance(value, str) or not SECRET_KEY.search(key):
        return False
    v = value.strip()
    if ENV_REF.match(v) or PLACEHOLDER.match(v) or len(v) < 8:
        return False
    if v.lower() in ("true", "false", "none", "null", "bearer", "basic", "oauth", "required"):
        return False
    return True


def pkg_unpinned(spec: str, sep: str) -> bool:
    """True if a package spec has no exact version. sep is '@' for npm, '==' for Python."""
    if sep == "@":
        base = spec[1:] if spec.startswith("@") else spec          # scoped: @org/pkg@1.2.3
        if "@" not in base:
            return True
        ver = base.rsplit("@", 1)[1]
        return ver in ("latest", "next", "") or not re.match(r"^\d", ver)
    return "==" not in spec


DOCKER_VALUE_FLAGS = {"-e", "--env", "-v", "--volume", "--name", "--network", "--net", "--mount", "-p",
                      "--publish", "--env-file", "-w", "--workdir", "--user", "-u", "--entrypoint", "-l", "--label",
                      "--platform", "--add-host", "--cap-add", "--cap-drop", "--memory", "-m", "--cpus", "--pull"}


def docker_image(args):
    """The image name in 'docker run [flags] IMAGE [cmd...]'."""
    rest = args[args.index("run") + 1:]
    i = 0
    while i < len(rest):
        x = rest[i]
        if x in DOCKER_VALUE_FLAGS:
            i += 2
            continue
        if x.startswith("-"):
            i += 1
            continue
        return x
    return None


def first_package(args, skip_flags_with_value=()):
    it = iter(args)
    for a in it:
        if a in skip_flags_with_value:
            next(it, None)
            continue
        if a.startswith("-"):
            continue
        return a
    return None


# ---- Known-vulnerable servers -------------------------------------------------------------------
# Reads a local copy of an advisory list: the index.json from github.com/goutham-valugula/mcp-advisories,
# a folder of OSV records, or a single OSV file. Nothing is downloaded: you pass the file.

def _norm(ecosystem: str, name: str) -> tuple[str, str]:
    eco = ecosystem.lower()
    if eco == "pypi":
        return eco, re.sub(r"[-_.]+", "-", name).lower()
    return eco, name


def _osv_to_entry(rec: dict) -> dict | None:
    if not isinstance(rec, dict) or not isinstance(rec.get("affected"), list):
        return None
    mcp = (rec.get("database_specific") or {}).get("mcp") or {}
    sev = mcp.get("severity") or str((rec.get("database_specific") or {}).get("severity", "")).lower() or "high"
    issue = mcp.get("issue_type") or ("malicious-package" if str(rec.get("id", "")).startswith("MAL-") else "")
    return {"id": rec.get("id", "?"), "aliases": rec.get("aliases", []), "summary": rec.get("summary", ""),
            "severity": sev, "issue_type": issue, "fix": mcp.get("fix", ""),
            "affected": [{"ecosystem": a.get("package", {}).get("ecosystem", ""), "name": a.get("package", {}).get("name", ""),
                          "ranges": [r.get("events", []) for r in a.get("ranges", []) if r.get("type") != "GIT"],
                          "versions": a.get("versions", [])}
                         for a in rec["affected"] if isinstance(a, dict)]}


def load_advisories(path: Path) -> list[dict]:
    """Load advisories from an mcp-advisories index.json, an OSV record, or a folder of either."""
    files = sorted(path.rglob("*.json")) if path.is_dir() else [path]
    if path.is_dir() and (path / "index.json").is_file():
        files = [path / "index.json"]
    out = []
    for f in files:
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            continue
        if isinstance(data, dict) and isinstance(data.get("advisories"), list):
            out += [a for a in data["advisories"] if isinstance(a, dict) and isinstance(a.get("affected"), list)]
        else:
            e = _osv_to_entry(data)
            if e:
                out.append(e)
    return out


def _vkey(v: str):
    """Sort key for npm semver and PyPI-style versions. Good enough for advisory ranges, not a full spec."""
    v = str(v).strip().lstrip("vV").split("+", 1)[0]
    main, _, pre = v.partition("-")
    m = re.match(r"^(\d+(?:\.\d+)*)(?:(a|b|rc|alpha|beta|dev|pre)\.?(\d*))?", main)
    if not m:
        return ((0,), 0, ())
    nums = tuple(int(x) for x in m.group(1).split("."))
    nums = nums + (0,) * (4 - len(nums)) if len(nums) < 4 else nums
    tag = pre or (m.group(2) or "")
    if not tag:
        return (nums, 1, ())
    parts = tuple((0, int(x)) if x.isdigit() else (1, x) for x in re.split(r"[.\-]", tag + (m.group(3) or "")) if x)
    return (nums, 0, parts)


def version_affected(version: str, entry_aff: dict) -> bool:
    if version in [str(x) for x in entry_aff.get("versions", [])]:
        return True
    k = _vkey(version)
    for events in entry_aff.get("ranges", []):
        lo, hi, hi_incl = None, None, False
        for e in events:
            if "introduced" in e:
                lo = e["introduced"]
            elif "fixed" in e:
                hi = e["fixed"]
            elif "last_affected" in e:
                hi, hi_incl = e["last_affected"], True
        if lo is None:
            continue
        if lo != "0" and k < _vkey(lo):
            continue
        if hi is None or k < _vkey(hi) or (hi_incl and k == _vkey(hi)):
            return True
    return False


def open_ended(entry_aff: dict) -> bool:
    """True if some range has no fixed or last_affected event: no safe version exists."""
    return any(not any("fixed" in e or "last_affected" in e for e in events) for events in entry_aff.get("ranges", []))


def launched_package(base: str, args: list[str]):
    """(ecosystem, name, version or None, spec) for npx/uvx-style launches, else None."""
    if base in ("npx", "bunx", "pnpx") or (base in ("pnpm", "yarn") and args[:1] in (["dlx"], ["exec"])):
        spec = first_package(args[1:] if base in ("pnpm", "yarn") else args, ("-p", "--package"))
        if not spec:
            return None
        body = spec[1:] if spec.startswith("@") else spec
        name, ver = (spec, None)
        if "@" in body:
            name, ver = spec.rsplit("@", 1)
        exact = ver if ver and re.match(r"^\d+(\.\d+)*([-+][0-9A-Za-z.-]+)?$", ver) else None
        return "npm", name, exact, spec
    if base in ("uvx", "pipx") or (base == "uv" and args[:2] == ["tool", "run"]):
        rest = args[2:] if base == "uv" else (args[1:] if base == "pipx" and args[:1] == ["run"] else args)
        frm = next((rest[i + 1] for i, x in enumerate(rest[:-1]) if x == "--from"), None)
        spec = frm or first_package(rest, ("--from", "--with", "--python", "-p"))
        if not spec or spec.startswith(("git+", "http", "/", ".")):
            return None
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(==\s*([0-9][^,;\s]*))?", spec)
        if not m:
            return None
        return "PyPI", m.group(1), m.group(3), spec
    return None


def check_advisories(a: "Audit", file, name, base, args, advisories):
    pkg = launched_package(base, args)
    if not pkg or not advisories:
        return
    eco, pname, version, spec = pkg
    key = _norm(eco, pname)
    history = []  # advisories an unpinned launch may still hit through an older cached copy
    for adv in advisories:
        affs = [x for x in adv.get("affected", []) if _norm(x.get("ecosystem", ""), x.get("name", "")) == key]
        if not affs:
            continue
        cves = [x for x in adv.get("aliases", []) if x.startswith("CVE-")] or adv.get("aliases", [])[:1]
        ids = adv["id"] + (f" ({', '.join(cves)})" if cves else "")
        what = adv.get("summary") or "known vulnerability"
        fix = adv.get("fix") or "Upgrade to a fixed version, or remove the server"
        malicious = adv.get("issue_type") == "malicious-package"
        rule = "malicious-package" if malicious else "known-vulnerable-package"
        if version:
            if any(version_affected(version, x) for x in affs):
                sev = "high" if malicious or adv.get("severity") in ("critical", "high") else "medium"
                a.add(sev, file, name, rule, f"'{pname}@{version}' is affected by {ids}: {what}", fix)
        elif any(open_ended(x) for x in affs):
            a.add("high", file, name, rule,
                  f"'{spec}' runs the latest release, which is affected by {ids} with no fixed release: {what}", fix)
        else:
            history.append((ids, fix))
    if history:
        a.add("low", file, name, "vulnerable-history",
              f"'{spec}' has no fixed version, and older releases are affected by {', '.join(i for i, _ in history)}; "
              "a cached older copy may still run",
              "Pin a version that includes the fix. " + history[0][1])

class Audit:
    def __init__(self, advisories=None):
        self.findings, self.files, self.servers = [], [], 0
        self.advisories = advisories or []

    def add(self, sev, file, server, rule, msg, fix):
        self.findings.append({"severity": sev, "file": str(file), "server": server, "rule": rule,
                              "finding": msg, "fix": fix})


def check_server(a: Audit, file, name, srv, file_has_world_read=False):
    a.servers += 1
    if srv.get("disabled") is True:
        a.add("info", file, name, "disabled", "Server is disabled", "Remove it if it is no longer needed")
    cmd = str(srv.get("command", "")).strip()
    base = os.path.basename(cmd).lower().removesuffix(".exe").removesuffix(".cmd")
    args = [str(x) for x in srv.get("args", []) if isinstance(x, (str, int, float))]
    env = srv.get("env") if isinstance(srv.get("env"), dict) else {}
    headers = srv.get("headers") if isinstance(srv.get("headers"), dict) else {}
    url = str(srv.get("url") or srv.get("serverUrl") or "")

    # Secrets: literal values in env/headers, and token-shaped strings anywhere
    for where, block in (("env", env), ("headers", headers)):
        for k, v in block.items():
            label = secret_in(str(v))
            if label or is_literal_secret(k, v):
                a.add("high", file, name, "hardcoded-secret",
                      f"{where}.{k} holds a literal {label or 'secret'} ({mask(v)})",
                      "Move it to your OS keychain or a secrets manager and reference an environment variable "
                      "(e.g. \"${" + k + "}\"); rotate it if this file was ever shared or committed")
    for i, v in enumerate(args + [url]):
        label = secret_in(v)
        if label:
            a.add("high", file, name, "secret-in-args", f"{'url' if i == len(args) else f'args[{i}]'} contains a {label} ({mask(v)})",
                  "Pass secrets through env, not args or URLs: args show up in process lists and logs")
    if re.search(r"(?i)[?&](api[_-]?key|token|key|secret|access_token)=[^&\s]{8,}", url):
        a.add("high", file, name, "secret-in-url", "URL query string carries a key or token",
              "Send it as a header from an environment variable instead")

    # Remote servers
    if url:
        host = re.sub(r"^[a-z]+://", "", url).split("/")[0].split("@")[-1].split(":")[0].lower()
        local = host in ("localhost", "127.0.0.1", "::1", "[::1]") or host.endswith(".localhost")
        if url.lower().startswith("http://") and not local:
            a.add("high", file, name, "plain-http", f"Remote server over plain HTTP ({host})",
                  "Use https:// so tool calls and tokens are not readable on the network")
        if not local:
            a.add("info", file, name, "remote-server", f"Remote server at {host}",
                  "Make sure you trust its operator: it sees every request your assistant sends it")

    # Launchers and pinning
    if base in ("sudo", "doas", "runas"):
        a.add("high", file, name, "runs-as-root", f"Server is started with {base}",
              "Run MCP servers as your normal user; give them only the access they need")
    if base in ("npx", "bunx", "pnpx") or (base in ("pnpm", "yarn") and args[:1] in (["dlx"], ["exec"])):
        pkg = first_package(args[1:] if base in ("pnpm", "yarn") else args, ("-p", "--package"))
        if pkg and pkg_unpinned(pkg, "@"):
            a.add("medium", file, name, "unpinned-package",
                  f"{base} runs '{pkg}' without a fixed version, so a new release runs automatically",
                  f"Pin an exact version, e.g. {pkg.split('@latest')[0]}@1.2.3, and update deliberately")
    if base in ("uvx", "pipx") or (base == "uv" and args[:2] == ["tool", "run"]):
        rest = args[2:] if base == "uv" else (args[1:] if base == "pipx" and args[:1] == ["run"] else args)
        pkg = first_package(rest, ("--from", "--with", "--python", "-p"))
        frm = next((rest[i + 1] for i, x in enumerate(rest[:-1]) if x == "--from"), None)
        spec = frm or pkg
        if spec and not spec.startswith(("git+", "http", "/", ".")) and pkg_unpinned(spec, "=="):
            a.add("medium", file, name, "unpinned-package", f"{base} runs '{spec}' without a fixed version",
                  f"Pin it, e.g. {spec}==1.2.3 (or --from {spec}==1.2.3)")
    check_advisories(a, file, name, base, args, a.advisories)
    if base in ("docker", "podman") and "run" in args:
        joined = " ".join(args)
        if "--privileged" in args:
            a.add("high", file, name, "docker-privileged", "Container runs with --privileged (full host access)",
                  "Remove --privileged; add only the specific capability the server needs")
        if re.search(r"(^|\s)(-v|--volume|--mount)[ =]?\S*(/var/run/docker\.sock|//\./pipe/docker_engine)", joined):
            a.add("high", file, name, "docker-socket", "Docker socket is mounted into the container (equivalent to root on the host)",
                  "Do not mount the Docker socket into MCP servers")
        if re.search(r"(^|\s)(-v|--volume)[ =]?/:|source=/,|src=/,", joined):
            a.add("high", file, name, "docker-root-mount", "Host root filesystem is mounted into the container",
                  "Mount only the folder the server needs, read-only where possible")
        if re.search(r"--(network|net)[ =]host", joined):
            a.add("medium", file, name, "docker-host-network", "Container shares the host network",
                  "Use the default bridge network unless the server must reach host-only services")
        image = docker_image(args)
        if image and "@sha256:" not in image:
            tag = image.rsplit("/", 1)[-1]
            if ":" not in tag or tag.endswith(":latest"):
                a.add("medium", file, name, "unpinned-image", f"Image '{image}' has no fixed tag",
                      "Pin a version tag, or better a digest (image@sha256:...)")
    if base in ("bash", "sh", "zsh", "cmd", "powershell", "pwsh") and any(x in ("-c", "/c", "-Command", "-command") for x in args):
        a.add("medium", file, name, "shell-wrapper", f"Server is launched through a {base} command string",
              "Call the server binary directly so the exact command is reviewable")
    if any(re.match(r"(?i)^(curl|wget|iwr|invoke-webrequest)\b", x) or "| sh" in x or "|bash" in x.replace(" ", "")
           for x in args):
        a.add("high", file, name, "download-and-run", "Launch command downloads and runs code",
              "Install the server once from a reviewed source and run the installed copy")

    # Broad filesystem access
    home = str(Path.home())
    for x in args:
        if x in ("/", "~", "~/", home, home + "/", "C:\\", "C:/", "C:\\\\", "/Users", "/home", "%USERPROFILE%"):
            a.add("medium", file, name, "broad-filesystem", f"Server is given access to '{x}'",
                  "Point it at the specific project folder instead of the whole disk or home directory")
    if file_has_world_read and any(x["server"] == name and x["file"] == str(file) and x["rule"] == "hardcoded-secret"
                                   for x in a.findings):
        a.add("medium", file, name, "file-permissions", "Config file holding a secret is readable by other users",
              "chmod 600 the file (and move the secret out of it)")


def audit_file(a: Audit, path: Path):
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        data = json.loads(strip_jsonc(text)) if path.suffix == ".json" and "//" in text else None
        if data is None:
            return
    servers = list(find_servers(data))
    if not servers:
        return
    a.files.append(str(path))
    world = False
    if os.name == "posix":
        try:
            world = bool(path.stat().st_mode & (stat.S_IROTH | stat.S_IRGRP))
        except OSError:
            pass
    for _, name, srv in servers:
        check_server(a, path, name, srv, world)


def strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas (VS Code settings are JSONC)."""
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\":
                out.append(text[i + 1: i + 2])
                i += 1
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            out.append(c)
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        else:
            out.append(c)
        i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def scan_dir(root: Path):
    skip = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next"}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip]
        for f in filenames:
            if f in CONFIG_NAMES:
                yield Path(dirpath) / f


def line_of(path, needle):
    try:
        for i, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
            if f'"{needle}"' in line:
                return i
    except (OSError, UnicodeDecodeError):
        pass
    return 1


def to_markdown(a: Audit):
    order = {s: i for i, s in enumerate(reversed(SEVERITY))}
    f = sorted(a.findings, key=lambda x: (order[x["severity"]], x["file"], x["server"]))
    counts = ", ".join(f"{sum(x['severity'] == s for x in f)} {s}" for s in reversed(SEVERITY))
    checked = f" Checked against {len(a.advisories)} known advisories." if a.advisories else ""
    out = ["# MCP config audit", "",
           f"{a.servers} server(s) in {len(a.files)} file(s). **Findings:** {counts}.{checked}", ""]
    if not a.files:
        out.append("No MCP config files found. Pass file paths or use --scan DIR.")
    elif f:
        out += ["| Severity | Server | Finding | Fix | File |", "|---|---|---|---|---|"]
        out += [f"| {x['severity']} | {x['server']} | {x['finding']} | {x['fix']} | {x['file']} |" for x in f]
    else:
        out.append("No issues found.")
    out += ["", "_Secrets are masked in this report. Nothing was started or sent anywhere._"]
    return "\n".join(out)


def to_sarif(a: Audit):
    level = {"high": "error", "medium": "warning", "low": "note", "info": "note"}
    rules = sorted({x["rule"] for x in a.findings})
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "mcp-config-audit", "version": __version__,
                                "rules": [{"id": r, "shortDescription": {"text": r.replace("-", " ")}} for r in rules]}},
            "results": [{
                "ruleId": x["rule"], "level": level[x["severity"]],
                "message": {"text": f"[{x['server']}] {x['finding']}. Fix: {x['fix']}"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": os.path.relpath(x["file"]).replace(os.sep, "/")},
                    "region": {"startLine": line_of(x["file"], x["server"])}}}],
            } for x in a.findings],
        }],
    }


def main(argv=None):
    ap = argparse.ArgumentParser(prog="mcp_config_audit", description="Audit MCP server configs for risky settings.")
    ap.add_argument("paths", nargs="*", help="config files to audit (default: known locations on this machine)")
    ap.add_argument("--scan", action="append", default=[], metavar="DIR", help="find MCP configs under DIR (repeatable)")
    ap.add_argument("--format", choices=["markdown", "json", "sarif"], default="markdown")
    ap.add_argument("--advisories", metavar="PATH",
                    help="flag servers with known vulnerabilities, using a local advisory list: index.json from "
                         "mcp-advisories, an OSV record, or a folder of them")
    ap.add_argument("--fail-on", choices=SEVERITY, help="exit 1 if any finding is at or above this severity")
    ap.add_argument("--version", action="version", version=__version__)
    args = ap.parse_args(argv)
    files = [Path(p) for p in args.paths]
    for d in args.scan:
        files += list(scan_dir(Path(d)))
    if not files:
        files = [p for p in default_locations() if p.is_file()]
    advisories = []
    if args.advisories:
        apath = Path(args.advisories)
        if not apath.exists():
            ap.error(f"--advisories: {apath} not found")
        advisories = load_advisories(apath)
        if not advisories:
            ap.error(f"--advisories: no advisories found in {apath}")
    a = Audit(advisories)
    for p in dict.fromkeys(files):
        audit_file(a, p)
    if args.format == "json":
        print(json.dumps({"version": __version__, "files": a.files, "servers": a.servers, "advisories": len(advisories),
                          "findings": a.findings}, indent=2))
    elif args.format == "sarif":
        print(json.dumps(to_sarif(a), indent=2))
    else:
        print(to_markdown(a))
    if args.fail_on:
        t = SEVERITY.index(args.fail_on)
        return 1 if any(SEVERITY.index(x["severity"]) >= t for x in a.findings) else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
