"""The 2 Jan 2027 ledger section, in CHANGELOG.cves.md: mcp-sqlalchemy gets a pin; five advisories for npm `eve`,
two for the MCP Inspector and one for `mcp-server-git` are left to the advisory feed; Data-Analysis-Agent and
mcp-network-tool are out of scope.

NVD's records are saved, unedited, under tests/fixtures/nvd_cna, and the repositories' advisories, trimmed, under
tests/fixtures/repo_advisories. Nothing here touches the network or the shipped feed.
"""

from __future__ import annotations

import importlib.util
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from agent_audit_kit import advisory_feed, nvd_feed
from agent_audit_kit.engine import run_scan
from agent_audit_kit.models import Severity
from agent_audit_kit.rules.builtin import RULES
from agent_audit_kit.rules.fixable import PIN_TABLE_FIXABLE
from agent_audit_kit.scanners.known_vulns import evidence_ids
from _feed_parts import advisories

HERE = Path(__file__).parent
REPO = HERE.parent
CVES = HERE / "fixtures" / "cves"
LEDGER = REPO / "CHANGELOG.cves.md"
KNOWN, LAUNCH = "AAK-KNOWN-VULN-001", "AAK-KNOWN-VULN-003"
RULE = "AAK-MCP-SQLALCHEMY-CVE-2026-163791-001"
SQL, NETWORK, ANALYSIS = "CVE-2026-163791", "CVE-2026-163793", "CVE-2026-163973"
SQL_GHSA = "GHSA-pfcq-rhxq-69q5"    # mcp-sqlalchemy's own advisory, for the same flaw as its CVE
SCORES = {SQL: "4.3", NETWORK: "5.3", ANALYSIS: "9.8"}
RCE, WORKFLOW, CHECKOUT, GIT_TOOL, PROXY = (
    "GHSA-m5mm-pvjp-746j", "GHSA-m5vp-q3xq-jp2r", "GHSA-p6jp-67cr-m7rg", "GHSA-7pxx-66m4-vx7f", "GHSA-gcff-c5fw-v576")
BODIES, PANEL, GIT = "GHSA-hw5f-c6cc-f6q2", "GHSA-c258-5chc-p923", "GHSA-767g-jfjh-q6cm"
#: Each advisory's score and the level the feed reports it at.
ADVISORIES = {
    RCE: ("9.8", "critical"), WORKFLOW: ("7.5", "high"), CHECKOUT: ("6.8", "medium"), GIT_TOOL: ("6.8", "medium"),
    PROXY: ("5.3", "medium"), BODIES: ("6.5", "medium"), PANEL: ("4.3", "medium"), GIT: ("n/a", "low"),
}
ISSUES = {ANALYSIS: 1797, RCE: 1798, WORKFLOW: 1799, CHECKOUT: 1800, GIT_TOOL: 1801, BODIES: 1802, NETWORK: 1803,
          PROXY: 1804, SQL: 1805, PANEL: 1806}
PAGES = {
    "vercel/eve": "vercel_eve_2027-01-01",
    "modelcontextprotocol/inspector": "modelcontextprotocol_inspector_2027-01-02",
    "modelcontextprotocol/servers": "modelcontextprotocol_servers_2027-01-01",
}
INSPECTOR = "@modelcontextprotocol/inspector"
NOW = datetime(2027, 1, 2, 14, tzinfo=timezone.utc)


def _nvd(cve: str) -> dict[str, Any]:
    (vuln,) = json.loads((HERE / "fixtures" / "nvd_cna" / f"{cve}.json").read_text(encoding="utf-8"))["vulnerabilities"]
    return vuln


def _page(repo: str) -> list[dict[str, Any]]:
    page = HERE / "fixtures" / "repo_advisories" / f"{PAGES[repo]}.json"
    data: list[dict[str, Any]] = json.loads(page.read_text(encoding="utf-8"))
    return data


def _write(root: Path, name: str, text: str) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    return root


def _mcp(root: Path, command: str, *args: str) -> Path:
    return _write(root, ".mcp.json", json.dumps({"mcpServers": {"x": {"command": command, "args": list(args)}}}))


@pytest.fixture
def feed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A bundled feed holding what NVD's three records map to, and the eight advisories."""
    nvd = [e for cve in SCORES for e in nvd_feed.record_entries(
        _nvd(cve), nvd_feed.load_package_map(), nvd_feed.Tally(), nvd_feed.load_launch_map())]
    rows = [e for repo in PAGES for a in _page(repo)
            for e in advisory_feed.repo_advisory_entries(a, repo, advisory_feed.load_repo_sources())]
    assert nvd == []  # the records name repositories, and no reviewed row maps one
    _write(tmp_path / "feed", "advisories.json", json.dumps({
        "generated_at": "2027-01-02T04:00:00Z", "source": "test", "entries": [], "nvd": nvd, "launch": [],
        "repo_advisories": rows}))
    monkeypatch.setattr(advisory_feed, "BUNDLED_FEED", tmp_path / "feed" / "advisories.json")


def _levels(root: Path) -> dict[str, str]:
    """Each advisory the feed rules name in a scan of `root`, with its level."""
    return {ident: level.value for f in run_scan(project_root=root, rules=[KNOWN, LAUNCH]).findings
            for text, level in advisories(f) for ident in evidence_ids(text)}


def _worst(root: Path) -> set[Severity]:
    return {f.severity for f in run_scan(project_root=root, rules=[KNOWN, LAUNCH]).findings}


def test_the_scores_are_the_records_own() -> None:
    for cve, score in SCORES.items():
        metrics = _nvd(cve)["cve"]["metrics"]["cvssMetricV31"]
        assert {float(m["cvssData"]["baseScore"]) for m in metrics} == {float(score)}, cve
    found = {a["ghsa_id"]: str(a["cvss_severities"]["cvss_v3"]["score"] or "n/a") for r in PAGES for a in _page(r)}
    assert found == {ghsa: score for ghsa, (score, _level) in ADVISORIES.items()}
    assert {a["cve_id"] for r in PAGES for a in _page(r)} == {None}


# ---- mcp-sqlalchemy: the new pin ------------------------------------------------------------


@pytest.mark.parametrize(("requirement", "reported"), [
    ("mcp-sqlalchemy==0.1.0", False), ("mcp-sqlalchemy==0.2.0", True), ("mcp-sqlalchemy==0.2.1", True),
    ("mcp-sqlalchemy==0.2.4", True), ("mcp-sqlalchemy[postgresql]==0.2.4", True), ("mcp-sqlalchemy>=0.2", True),
    ("mcp-sqlalchemy==0.2.5", False), ("mcp-sqlalchemy", False),
])
def test_the_pin(tmp_path: Path, requirement: str, reported: bool) -> None:
    found = run_scan(project_root=_write(tmp_path, "requirements.txt", requirement + "\n"), rules=[RULE]).findings
    assert [(f.rule_id, f.severity) for f in found] == ([(RULE, Severity.MEDIUM)] if reported else [])


def test_an_npm_package_of_the_same_name_is_not_reported(tmp_path: Path) -> None:
    root = _write(tmp_path, "package.json", json.dumps({"dependencies": {"mcp-sqlalchemy": "0.2.4"}}))
    assert run_scan(project_root=root, rules=[RULE]).findings == []


@pytest.mark.parametrize(("spec", "reported"), [
    ("mcp-sqlalchemy==0.2.4", True), ("mcp-sqlalchemy[postgresql]==0.2.4", True), ("mcp-sqlalchemy==0.2.5", False),
    ("mcp-sqlalchemy[postgresql]", False),
])
def test_a_uvx_launch(tmp_path: Path, spec: str, reported: bool) -> None:
    found = run_scan(project_root=_mcp(tmp_path, "uvx", spec), rules=[RULE]).findings
    assert [f.rule_id for f in found] == ([RULE] if reported else [])


def test_fixtures_positive_and_negative() -> None:
    for side, rules in (("vulnerable", {RULE}), ("negative", set())):
        found = run_scan(project_root=CVES / "cve-2026-163791-mcp-sqlalchemy" / side, rules=[RULE]).findings
        assert {f.rule_id for f in found} == rules, side


def test_the_records_rules_cite() -> None:
    def cited(ident: str) -> list[str]:
        return [r.rule_id for r in RULES.values() if ident in (*r.cve_references, *r.incident_references)]

    assert cited(SQL) == cited(SQL_GHSA) == [RULE] and RULE in PIN_TABLE_FIXABLE
    for ident in (NETWORK, ANALYSIS, *ADVISORIES):
        assert cited(ident) == [], ident


# ---- the advisories left to the feed --------------------------------------------------------


@pytest.mark.parametrize(("name", "version", "named"), [
    ("eve", "0.10.9", set()), ("eve", "0.11.0", {CHECKOUT, PROXY}), ("eve", "0.11.8", {CHECKOUT, PROXY}),
    ("eve", "0.11.9", {RCE, WORKFLOW, CHECKOUT, PROXY}), ("eve", "0.65.0", {RCE, WORKFLOW, CHECKOUT, PROXY}),
    ("eve", "0.66.0", {RCE, WORKFLOW, CHECKOUT, GIT_TOOL, PROXY}),
    ("eve", "0.83.0", {RCE, WORKFLOW, CHECKOUT, GIT_TOOL, PROXY}),
    ("eve", "1.10.0", {RCE, WORKFLOW, CHECKOUT, GIT_TOOL, PROXY}),
    ("eve", "1.11.0", {WORKFLOW, CHECKOUT, GIT_TOOL, PROXY}), ("eve", "1.33.0", {WORKFLOW, CHECKOUT, GIT_TOOL, PROXY}),
    ("eve", "1.34.0", set()),
    (INSPECTOR, "1.0.10", {BODIES}), (INSPECTOR, "1.0.11", set()), (INSPECTOR, "2.0.0", {BODIES}),
    (INSPECTOR, "2.1.0", {BODIES}), (INSPECTOR, "2.2.0", {BODIES, PANEL}), (INSPECTOR, "2.21.0", {BODIES, PANEL}),
    (INSPECTOR, "2.22.0", set()),
    (f"{INSPECTOR}-server", "1.0.10", set()),  # named by the advisory, read by no row
])
def test_what_the_feed_reports_on_npm(tmp_path: Path, feed: None, name: str, version: str, named: set[str]) -> None:
    root = _write(tmp_path / "p", "package.json", json.dumps({"dependencies": {name: version}}))
    assert _levels(root) == {ghsa: ADVISORIES[ghsa][1] for ghsa in named}


@pytest.mark.parametrize(("version", "worst"), [
    ("1.10.0", {Severity.CRITICAL}), ("1.33.0", {Severity.HIGH}), ("1.34.0", set())])
def test_an_npx_launch_of_eve(tmp_path: Path, feed: None, version: str, worst: set[Severity]) -> None:
    assert _worst(_mcp(tmp_path / "p", "npx", "-y", f"eve@{version}")) == worst


@pytest.mark.parametrize(("requirement", "named"), [
    ("mcp-server-git==2026.12.25", {GIT: "low"}), ("mcp-server-git==2027.1.1", {}),
    # Nothing in the feed maps these three records.
    ("mcp-sqlalchemy==0.2.4", {}), ("mcp-network-tools==1.0.0", {}), ("data-analysis-agent==0.0.2", {}),
])
def test_what_the_feed_reports_on_pypi(tmp_path: Path, feed: None, requirement: str, named: dict[str, str]) -> None:
    assert _levels(_write(tmp_path / "p", "requirements.txt", requirement + "\n")) == named


# ---- the watcher and the ledger -------------------------------------------------------------


_HEADING = re.compile(r"\n## 2027-01-02 \((?:unreleased|v\d+\.\d+\.\d+)\): 11 records, 10 filed as #1797 to #1806")
_IDS = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3})\b")
ROWS = {*SCORES, *ADVISORIES}


def _split() -> tuple[str, str]:
    """This section, and the ledger without it."""
    text = LEDGER.read_text(encoding="utf-8")
    match = _HEADING.search(text)
    assert match
    end = text.index("\n## ", match.start() + 1)
    return text[match.start():end], text[:match.start()] + text[end:]


def _http(url: str, _token: str) -> object:
    return next((_page(repo) for repo in PAGES if f"/repos/{repo}/" in url), [])


def _dry_run(ledger: Path, state: Path) -> set[str]:
    """The ids the watcher would file with its cap lifted."""
    spec = importlib.util.spec_from_file_location("cve_watcher_0102", REPO / "scripts" / "cve_watcher.py")
    assert spec is not None and spec.loader is not None
    w: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(w)
    w.MAX_NEW_PER_RUN = 100
    records = [{"cve": _nvd(cve)["cve"]} for cve in sorted(SCORES)]
    found, _state = w.collect_new_cves(
        changelog_path=ledger, state_path=state, owner_repo=None, fetcher=lambda _keyword: records,
        osv_source=lambda _suppressed: [],
        nvd_source=lambda suppressed: w.nvd_package_records(
            suppressed, pages=lambda _query: [{"vulnerabilities": records}], now=NOW),
        repo_source=lambda suppressed: w.repo_advisory_records(suppressed, http=_http, token="t", now=NOW))
    return {str(entry["id"]) for entry in found}


def test_the_watcher_files_these_only_without_the_section(tmp_path: Path) -> None:
    assert _dry_run(LEDGER, tmp_path / "with.json") == set()
    (tmp_path / "ledger.md").write_text(_split()[1], encoding="utf-8")
    assert _dry_run(tmp_path / "ledger.md", tmp_path / "without.json") == ROWS


def test_the_rows() -> None:
    section, rest = _split()
    rows = {m.group(1): line for line in section.splitlines() if (m := re.match(r"\| ((?:CVE|GHSA)-[\w-]+)", line))}
    assert set(rows) == ROWS
    assert set(_IDS.findall(section)) == {*ROWS, SQL_GHSA}
    assert not {*ROWS, SQL_GHSA} & set(_IDS.findall(rest))
    for ident, row in rows.items():
        score = SCORES[ident] if ident in SCORES else ADVISORIES[ident][0]
        assert row.split(" | ")[1] == score, ident
        assert row.endswith(f"| #{ISSUES[ident]} |" if ident in ISSUES else "| not filed |"), ident
        said = "**New pin**" if ident == SQL else "**Out of scope**" if ident in SCORES else (
            f"**Advisory feed**: AAK-KNOWN-VULN-001 at {ADVISORIES[ident][1].upper()}")
        assert said in row, ident
