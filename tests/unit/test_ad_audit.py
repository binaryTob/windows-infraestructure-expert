import json
import re
import stat
from datetime import datetime
from pathlib import Path
from unittest.mock import Mock

import pytest

from windows_expert import ad_audit
from windows_expert.execution import result

DOMAIN_SUMMARY = json.dumps({
    "s": "domain", "NetBIOS": "TEST", "FQDN": "test.example", "DN": "DC=test,DC=example",
    "DomainMode": "Windows2016Domain", "Forest": "test.example", "ForestMode": "Windows2016Forest",
    "ForestDomains": ["test.example"], "GlobalCatalogs": ["dc1.test.example"],
    "RecycleBin": 0, "MinPasswordLength": 7, "ComplexityEnabled": 0,
    "PasswordHistoryCount": 2, "ReversibleEncryption": 1, "MaxPasswordAgeDays": -1,
    "MinPasswordAgeDays": 0, "LockoutThreshold": 0, "LockoutDurationMinutes": -1,
    "LockoutObservationMinutes": 10,
})
DCS_SUMMARY = json.dumps({"s": "dcs", "Count": 1})
DC_ROW = json.dumps({
    "s": "dcs", "k": "row", "Host": "dc1.test.example", "OS": "Windows Server 2012 R2 Datacenter",
    "Version": "6.3 (9600)", "Site": "Default-First-Site-Name", "GlobalCatalog": 1, "ReadOnly": 0,
    "FSMO": ["PdcEmulationMaster"],
})
USERS_SUMMARY = json.dumps({
    "s": "users", "Total": 10, "Enabled": 4, "Disabled": 6, "Stale90": 2, "Stale180": 1,
    "NeverLoggedOn30d": 1, "PasswordNeverExpires": 1, "PasswordNotRequired": 1,
    "LockedOut": 0, "AdminCountEnabled": 0,
})
USER_ITEM = json.dumps({"s": "users", "k": "pwd_not_required", "n": "svc<script>|x", "d": None, "a": None})
MACHINE_SUMMARY = json.dumps({
    "s": "machine", "OS": "Windows Server 2012 R2 Datacenter", "Version": "6.3", "Build": "9600",
    "UptimeDays": 40, "Shares": ["NETLOGON", "SYSVOL"], "Services": ["NTDS=Running", "Kdc=Running"],
    "RunAsPPL": 0, "SmbServerSigning": None, "DaysSinceLastPatch": 400,
})
SECTION_OUTPUTS = {
    "domain": [DOMAIN_SUMMARY], "dcs": [DCS_SUMMARY, DC_ROW], "replication": [],
    "users": [USERS_SUMMARY, USER_ITEM], "groups": [], "gpo": [], "trusts": [],
    "machine": [MACHINE_SUMMARY],
}


def _data() -> dict:
    data = {}
    for name, summary in (("domain", DOMAIN_SUMMARY), ("dcs", DCS_SUMMARY),
                          ("users", USERS_SUMMARY), ("machine", MACHINE_SUMMARY)):
        parsed, items, malformed = ad_audit.parse_output([summary], name)
        assert malformed == 0
        data[name] = {"summary": parsed, "items": items}
    _, items, _ = ad_audit.parse_output([DC_ROW], "dcs")
    data["dcs"]["items"] = items
    _, items, _ = ad_audit.parse_output([USER_ITEM], "users")
    data["users"]["items"] = items
    return data


def test_parse_output_groups_summary_and_items() -> None:
    records = [
        json.dumps({"s": "replication", "Partners": 2, "Over12h": 1, "Over48h": 0, "WithFailures": 0}),
        json.dumps({"s": "replication", "k": "stale", "Partner": "CN=x", "Partition": "DC=x", "HoursSince": 30, "Failures": 1}),
        "not-json",
        json.dumps({"s": "other", "k": "stale"}),
        42,
    ]
    summary, items, malformed = ad_audit.parse_output(records, "replication")
    assert summary == {"Partners": 2, "Over12h": 1, "Over48h": 0, "WithFailures": 0}
    assert items["stale"][0]["HoursSince"] == 30
    assert malformed == 3


def test_evaluate_flags_default_policy_gaps() -> None:
    findings = ad_audit.evaluate(_data(), [], False)
    by_id = {item["id"]: item for item in findings}
    assert by_id["AD-PWD-01"]["severity"] == "high"  # reversible encryption
    assert by_id["AD-PWD-02"]["severity"] == "high"  # complexity off
    assert by_id["AD-PWD-03"]["severity"] == "high"  # length 7
    assert by_id["AD-PWD-05"]["severity"] == "high"  # no lockout
    assert by_id["AD-PWD-06"]["severity"] == "high"  # never expires
    assert by_id["AD-USR-01"]["severity"] == "high"
    assert by_id["AD-DC-01"]["severity"] == "high"  # 2012 R2
    assert by_id["AD-SRV-03"]["severity"] == "high"  # 400 days without patches
    assert by_id["AD-RB-01"]["severity"] == "low"


def test_evaluate_reports_sections_without_data() -> None:
    findings = ad_audit.evaluate({"domain": _data()["domain"]},
                                 [{"section": "users", "status": "timeout", "cause": "x"}], False)
    gap = [item for item in findings if item["id"] == "AD-DATA-01"]
    assert gap and gap[0]["severity"] == "medium"
    assert any("timeout" in text for item in gap for text in item["evidence"])


def test_evaluate_replication_bind_denied_and_empty_groups() -> None:
    data = _data()
    data["replication"] = {"summary": {"Partners": 0, "Over12h": 0, "Over48h": 0, "WithFailures": 0, "BindErrors": 4}, "items": {}}
    data["groups"] = {"summary": {"TotalGroups": 170, "AuditedGroups": 11},
                      "items": {"priv": [{"Name": "Domain Admins", "LocalName": "Admins. del dominio",
                                          "DirectMembers": 13, "MemberNames": ["a", "b"]},
                                         {"Name": "Account Operators", "LocalName": "Opers. de cuentas",
                                          "DirectMembers": 0, "MemberNames": []}]}}
    findings = {item["id"]: item for item in ad_audit.evaluate(data, [], False)}
    assert findings["AD-REP-01"]["severity"] == "medium"  # replication not verifiable
    assert findings["AD-GRP-01"]["severity"] == "medium" and "13" in findings["AD-GRP-01"]["title"]
    assert findings["AD-GRP-02-Account Operators"]["severity"] == "ok"  # least privilege


def test_markdown_contains_raw_remote_values_with_pipes_escaped_in_tables() -> None:
    markdown = ad_audit.build_markdown("lab", "test.example", _data(),
                                       ad_audit.evaluate(_data(), [], False), datetime(2026, 12, 18, 12, 0))
    assert "svc<script>|x" in markdown  # bullets keep the raw value
    table_row = [line for line in markdown.splitlines() if line.startswith("| OS |")][0] if any(
        line.startswith("| OS |") for line in markdown.splitlines()) else ""
    assert "<script>" not in table_row  # table cells are escaped


def test_html_is_escaped_and_complete() -> None:
    markdown = ad_audit.build_markdown("lab", "test.example", _data(),
                                       ad_audit.evaluate(_data(), [], False), datetime(2026, 12, 18, 12, 0))
    html = ad_audit.markdown_to_html(markdown, "t")
    assert "<script>" not in html and "svc&lt;script&gt;|x" in html
    assert html.startswith("<!DOCTYPE html>") and html.rstrip().endswith("</body></html>")
    assert "<table>" in html and "<li>" in html


@pytest.mark.parametrize("section, script", ad_audit.SECTIONS)
def test_audit_scripts_are_read_only(section: str, script: str) -> None:
    # Development safeguard for the bundled scripts, not an authorization claim.
    forbidden = re.compile(r"(?i)\b(?!(?:new-timespan)\b)(set|new|remove|stop|restart|disable|enable|move|add|"
                           r"update|import|invoke|out|reset|clear|rename|install|uninstall|register|unregister|"
                           r"start|copy|suspend|resume|debug)-[a-z]")
    assert not forbidden.search(script), f"section {section} contains a state-changing cmdlet"


def test_run_writes_reports_and_audits_sections(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    audit_dir = tmp_path / "windows-infrastructure-expert"
    audit_dir.mkdir()
    audit_file = audit_dir / "audit.jsonl"
    audit_file.touch(mode=0o600)

    scripts = {script: name for name, script in ad_audit.SECTIONS}

    def remote(alias, host, script, timeout, *, request_id=None):
        response = result("success", alias, request_id)
        response["output"] = SECTION_OUTPUTS[scripts[script]]
        return response

    execute = Mock(side_effect=remote)
    host = type("H", (), {"hostname": "dc.test.example"})()
    with audit_file.open("a") as handle:
        final = ad_audit.run("lab", host, None, None, result("not_started", "lab", "rid"),
                             handle.fileno(), execute)
    assert final["status"] == "success"
    reports = final["metadata"]["reports"]
    for path in (reports["markdown"], reports["html"], reports["raw"]):
        assert Path(path).is_file()
        assert stat.S_IMODE(Path(path).stat().st_mode) == 0o600
    markdown = Path(reports["markdown"]).read_text(encoding="utf-8")
    assert "# Auditoría de Active Directory — test.example" in markdown  # FQDN comes from the remote summary
    html = Path(reports["html"]).read_text(encoding="utf-8")
    assert "svc&lt;script&gt;|x" in html
    raw = json.loads(Path(reports["raw"]).read_text())
    assert raw["data"]["domain"]["summary"]["FQDN"] == "test.example"
    assert len(execute.call_args_list) == 8
    lines = [json.loads(line) for line in audit_file.read_text().splitlines()]
    assert len(lines) == 16  # started + done per section
    assert lines[0]["operation"] == "audit" and lines[0]["status"] == "started"
    assert all(entry["command_sha256"] for entry in lines)


def test_run_without_data_fails_cleanly(tmp_path: Path) -> None:
    audit_file = tmp_path / "audit.jsonl"
    audit_file.touch(mode=0o600)

    def remote(alias, host, script, timeout, *, request_id=None):
        response = result("timeout", alias, request_id)
        response["metadata"]["cause"] = "execution_timeout"
        return response

    host = type("H", (), {"hostname": "dc.test.example"})()
    with audit_file.open("a") as handle:
        final = ad_audit.run("lab", host, None, None, result("not_started", "lab", "rid"),
                             handle.fileno(), Mock(side_effect=remote))
    assert final["status"] == "powershell_error"
    assert final["metadata"]["cause"] == "execution_timeout"
    assert final["metadata"]["sections_failed"]
