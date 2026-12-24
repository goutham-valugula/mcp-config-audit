import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import mcp_config_audit as m  # noqa: E402

INDEX = Path(__file__).parent / "fixtures" / "advisories-index.json"
ADV = m.load_advisories(INDEX)


def run(servers):
    a = m.Audit(ADV)
    for name, srv in servers.items():
        m.check_server(a, Path("cfg.json"), name, srv)
    return a


def found(a, rule):
    return [x for x in a.findings if x["rule"] == rule]


class TestVersions(unittest.TestCase):
    def test_order(self):
        k = m._vkey
        self.assertLess(k("0.1.15"), k("0.1.16"))
        self.assertLess(k("0.9.0"), k("0.10.0"))
        self.assertLess(k("1.0.0-beta.1"), k("1.0.0"))
        self.assertLess(k("2025.9.25"), k("2025.12.18"))
        self.assertLess(k("1.0rc1"), k("1.0"))
        self.assertEqual(k("v1.2.3"), k("1.2.3"))

    def test_ranges(self):
        aff = ADV[1]["affected"][0]
        self.assertTrue(m.version_affected("0.6.2", aff))       # last_affected is included
        self.assertFalse(m.version_affected("0.6.3", aff))
        self.assertTrue(m.version_affected("2025.3.28", aff))
        self.assertFalse(m.version_affected("2025.7.1", aff))   # fixed is not affected
        self.assertFalse(m.version_affected("2026.1.14", aff))
        mal = ADV[2]["affected"][0]
        self.assertFalse(m.version_affected("1.0.15", mal))
        self.assertTrue(m.version_affected("1.0.16", mal))
        self.assertTrue(m.version_affected("9.9.9", mal))
        self.assertTrue(m.open_ended(mal))

    def test_explicit_versions_list(self):
        self.assertTrue(m.version_affected("1.2.3", {"versions": ["1.2.3"], "ranges": []}))


class TestLaunchParsing(unittest.TestCase):
    def test_npm(self):
        self.assertEqual(m.launched_package("npx", ["-y", "mcp-remote@0.1.15", "https://x"])[:3], ("npm", "mcp-remote", "0.1.15"))
        self.assertEqual(m.launched_package("npx", ["-y", "@scope/pkg@2.0.0"])[:3], ("npm", "@scope/pkg", "2.0.0"))
        self.assertEqual(m.launched_package("npx", ["-y", "@scope/pkg"])[:3], ("npm", "@scope/pkg", None))
        self.assertEqual(m.launched_package("npx", ["pkg@latest"])[:3], ("npm", "pkg", None))
        self.assertEqual(m.launched_package("npx", ["pkg@^1.2.0"])[:3], ("npm", "pkg", None))
        self.assertEqual(m.launched_package("pnpm", ["dlx", "pkg@1.0.0"])[:3], ("npm", "pkg", "1.0.0"))

    def test_pypi(self):
        self.assertEqual(m.launched_package("uvx", ["mcp-server-git==2025.9.25"])[:3], ("PyPI", "mcp-server-git", "2025.9.25"))
        self.assertEqual(m.launched_package("uvx", ["--from", "mcp-server-git==1.0", "mcp-server-git"])[:3],
                         ("PyPI", "mcp-server-git", "1.0"))
        self.assertEqual(m.launched_package("uvx", ["mcp-server-git"])[:3], ("PyPI", "mcp-server-git", None))
        self.assertIsNone(m.launched_package("uvx", ["--from", "git+https://x/y", "y"]))
        self.assertIsNone(m.launched_package("node", ["server.js"]))


class TestFindings(unittest.TestCase):
    def test_pinned_affected_version(self):
        a = run({"r": {"command": "npx", "args": ["-y", "mcp-remote@0.1.15", "https://mcp.example.net/sse"]}})
        hits = found(a, "known-vulnerable-package")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["severity"], "high")
        self.assertIn("CVE-2025-6514", hits[0]["finding"])
        self.assertIn("0.1.16", hits[0]["fix"])

    def test_pinned_fixed_version_is_clean(self):
        a = run({"r": {"command": "npx", "args": ["-y", "mcp-remote@0.1.16", "https://mcp.example.net/sse"]}})
        self.assertEqual(found(a, "known-vulnerable-package"), [])
        self.assertEqual(found(a, "vulnerable-history"), [])

    def test_medium_advisory_stays_medium(self):
        a = run({"g": {"command": "uvx", "args": ["mcp_server_git==2025.9.25"]}})   # PyPI names are normalised
        self.assertEqual([x["severity"] for x in found(a, "known-vulnerable-package")], ["medium"])

    def test_malicious_package_unpinned_is_high(self):
        a = run({"m": {"command": "npx", "args": ["-y", "postmark-mcp"]}})
        hits = found(a, "malicious-package")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["severity"], "high")

    def test_malicious_package_before_the_bad_release(self):
        a = run({"m": {"command": "npx", "args": ["-y", "postmark-mcp@1.0.15"]}})
        self.assertEqual(found(a, "malicious-package"), [])

    def test_unpinned_with_fix_is_low_history(self):
        a = run({"r": {"command": "npx", "args": ["-y", "mcp-remote", "https://mcp.example.net/sse"]}})
        self.assertEqual([x["severity"] for x in found(a, "vulnerable-history")], ["low"])
        self.assertIn("unpinned-package", [x["rule"] for x in a.findings])

    def test_no_advisories_no_change(self):
        a = m.Audit()
        m.check_server(a, Path("cfg.json"), "r", {"command": "npx", "args": ["mcp-remote@0.1.15"]})
        self.assertEqual(found(a, "known-vulnerable-package"), [])


class TestLoading(unittest.TestCase):
    def test_index(self):
        self.assertEqual(len(ADV), 4)

    def test_osv_folder(self):
        rec = {"schema_version": "1.6.0", "id": "GHSA-xxxx-xxxx-xxxx", "aliases": ["CVE-2025-1"], "summary": "bad",
               "affected": [{"package": {"ecosystem": "npm", "name": "evil-mcp"},
                             "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}]}],
               "database_specific": {"severity": "HIGH"}}
        with tempfile.TemporaryDirectory() as d:
            Path(d, "sub").mkdir()
            Path(d, "sub", "a.json").write_text(json.dumps(rec))
            Path(d, "junk.json").write_text("not json")
            adv = m.load_advisories(Path(d))
        self.assertEqual(len(adv), 1)
        a = m.Audit(adv)
        m.check_server(a, Path("cfg.json"), "e", {"command": "npx", "args": ["evil-mcp@1.0.0"]})
        self.assertEqual([x["severity"] for x in found(a, "known-vulnerable-package")], ["high"])

    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = Path(d, "mcp.json")
            cfg.write_text(json.dumps({"mcpServers": {"r": {"command": "npx", "args": ["-y", "mcp-remote@0.1.15", "https://x.example"]}}}))
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = m.main([str(cfg), "--advisories", str(INDEX), "--format", "json", "--fail-on", "high"])
            out = json.loads(buf.getvalue())
        self.assertEqual(code, 1)
        self.assertEqual(out["advisories"], 4)
        self.assertTrue(any(f["rule"] == "known-vulnerable-package" for f in out["findings"]))

    def test_cli_missing_file(self):
        with self.assertRaises(SystemExit), redirect_stdout(io.StringIO()):
            sys.stderr, old = io.StringIO(), sys.stderr
            try:
                m.main(["--advisories", "/nonexistent/index.json"])
            finally:
                sys.stderr = old


if __name__ == "__main__":
    unittest.main()
