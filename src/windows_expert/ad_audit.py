"""Read-only Active Directory audit: bundled scripts, findings, and reports.

The audit runs one PowerShell section at a time through the connector so each
operation stays inside the bounded streams of a single worker. Remote scripts
only read data and emit compact JSON records; interpretation happens locally,
where remote output is treated as untrusted data.
"""

import html
import hashlib
import json
import re
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

SEVERITIES = ("critical", "high", "medium", "low", "info", "ok")
ES = {"critical": "Críticos", "high": "Altos", "medium": "Medios", "low": "Bajos", "info": "Informativos", "ok": "Correcto"}

_DOMAIN_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$d = Get-ADDomain
$f = Get-ADForest
$p = Get-ADDefaultDomainPasswordPolicy
$maxAge = [long]$p.MaxPasswordAge.TotalDays
if ($maxAge -gt 100000) { $maxAge = -1 }
$lockMin = [long]$p.LockoutDuration.TotalMinutes
if ($lockMin -gt 100000) { $lockMin = -1 }
$rb = [int]($f.OptionalFeatures -contains [Guid]'766ddcd8-acd0-4305-9315-4df5034d2fac')
[pscustomobject]@{
  s = 'domain'; NetBIOS = [string]$d.NetBIOSName; FQDN = [string]$d.DNSRoot; DN = [string]$d.DistinguishedName
  DomainMode = [string]$d.DomainMode; Forest = [string]$f.Name; ForestMode = [string]$f.ForestMode
  ForestDomains = @([string[]]$f.Domains); GlobalCatalogs = @([string[]]$f.GlobalCatalogs)
  RecycleBin = $rb; MinPasswordLength = $p.MinPasswordLength; ComplexityEnabled = $p.ComplexityEnabled
  PasswordHistoryCount = $p.PasswordHistoryCount; ReversibleEncryption = $p.ReversibleEncryptionEnabled
  MaxPasswordAgeDays = $maxAge; MinPasswordAgeDays = [long]$p.MinPasswordAge.TotalDays
  LockoutThreshold = $p.LockoutThreshold; LockoutDurationMinutes = $lockMin
  LockoutObservationMinutes = [long]$p.LockoutObservationWindow.TotalMinutes
} | ConvertTo-Json -Compress -Depth 6
"""

_DCS_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$dcs = @(Get-ADDomainController -Filter *)
[pscustomobject]@{ s = 'dcs'; Count = $dcs.Count } | ConvertTo-Json -Compress
$dcs | ForEach-Object {
  [pscustomobject]@{
    s = 'dcs'; k = 'row'; Host = [string]$_.HostName; OS = [string]$_.OperatingSystem
    Version = [string]$_.OperatingSystemVersion; Site = [string]$_.Site
    GlobalCatalog = [int]$_.IsGlobalCatalog; ReadOnly = [int]$_.IsReadOnly
    FSMO = @([string[]]$_.OperationMasterRoles)
  } | ConvertTo-Json -Compress -Depth 6
}
"""

_REPLICATION_SCRIPT = r"""
$ErrorActionPreference = 'Continue'
$raw = @(repadmin.exe /showrepl * /csv 2>$null | Where-Object { $_ -is [string] })
$csv = @($raw | ConvertFrom-Csv)
$bindErrors = 0
$over12 = 0
$over48 = 0
$failed = 0
$staleItems = @()
$now = Get-Date
$invariant = [Globalization.CultureInfo]::InvariantCulture
foreach ($row in $csv) {
  $props = @($row.PSObject.Properties | ForEach-Object { [string]$_.Value })
  if ($props[0] -eq 'showrepl_ERROR') { $bindErrors++; continue }
  if ($props.Count -lt 3) { continue }
  $failures = 0
  [void][int]::TryParse($props[$props.Count - 1], [ref]$failures)
  if ($failures -gt 0) { $failed++ }
  $success = $null
  $stamp = $props[$props.Count - 3]
  if ($stamp -match '^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$') {
    try { $success = [datetime]::ParseExact($stamp, 'yyyy-MM-dd HH:mm:ss', $invariant) } catch { $success = $null }
  }
  if ($success) {
    $hours = [long]($now.Subtract($success).TotalHours)
    if ($hours -gt 48) { $over48++ }
    if ($hours -gt 12) {
      $over12++
      $staleItems += [pscustomobject]@{ Partner = $props[0] + '/' + $props[1]; Partition = $props[$props.Count - 4]
        HoursSince = $hours; Failures = $failures }
    }
  }
}
[pscustomobject]@{ s = 'replication'; Partners = ($csv.Count - $bindErrors); Over12h = $over12
  Over48h = $over48; WithFailures = $failed; BindErrors = $bindErrors } | ConvertTo-Json -Compress
$staleItems | Select-Object -First 15 | ForEach-Object {
  [pscustomobject]@{ s = 'replication'; k = 'stale'; Partner = [string]$_.Partner
    Partition = [string]$_.Partition; HoursSince = $_.HoursSince; Failures = $_.Failures } | ConvertTo-Json -Compress
}
"""

_USERS_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$c30 = (Get-Date).AddDays(-30)
$c90 = (Get-Date).AddDays(-90)
$c180 = (Get-Date).AddDays(-180)
$all = @(Get-ADUser -Filter * -Properties Enabled,LastLogonDate,PasswordNeverExpires,PasswordNotRequired,LockedOut,adminCount,whenCreated)
$enabled = @($all | Where-Object Enabled)
$stale = @($enabled | Where-Object { $_.LastLogonDate -and $_.LastLogonDate -lt $c90 } | Sort-Object LastLogonDate)
$neverExp = @($enabled | Where-Object PasswordNeverExpires)
$notReq = @($enabled | Where-Object PasswordNotRequired)
$locked = @($enabled | Where-Object LockedOut)
$admin = @($enabled | Where-Object { $_.adminCount -eq 1 })
$never = @($enabled | Where-Object { -not $_.LastLogonDate -and $_.whenCreated -and $_.whenCreated -lt $c30 })
[pscustomobject]@{ s = 'users'; Total = $all.Count; Enabled = $enabled.Count; Disabled = ($all.Count - $enabled.Count)
  Stale90 = $stale.Count
  Stale180 = @($stale | Where-Object { $_.LastLogonDate -lt $c180 }).Count
  NeverLoggedOn30d = $never.Count; PasswordNeverExpires = $neverExp.Count
  PasswordNotRequired = $notReq.Count; LockedOut = $locked.Count; AdminCountEnabled = $admin.Count
} | ConvertTo-Json -Compress
function Flag($k, $u, $d) {
  [pscustomobject]@{ s = 'users'; k = $k; n = [string]$u.SamAccountName; d = $d; a = $u.adminCount } |
    ConvertTo-Json -Compress
}
$stale | Select-Object -First 15 | ForEach-Object {
  Flag 'stale' $_ ([long]((New-TimeSpan $_.LastLogonDate (Get-Date)).TotalDays))
}
$neverExp | Select-Object -First 15 | ForEach-Object { Flag 'never_expires' $_ $null }
$notReq | Select-Object -First 15 | ForEach-Object { Flag 'pwd_not_required' $_ $null }
$never | Select-Object -First 15 | ForEach-Object { Flag 'never_logged_on' $_ $null }
"""

_GROUPS_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$total = @(Get-ADGroup -Filter *).Count
$domainSid = (Get-ADDomain).DomainSid.Value
$targets = @(
  @{ Name = 'Domain Admins'; Sid = "$domainSid-512" },
  @{ Name = 'Schema Admins'; Sid = "$domainSid-518" },
  @{ Name = 'Enterprise Admins'; Sid = "$domainSid-519" },
  @{ Name = 'Group Policy Creator Owners'; Sid = "$domainSid-520" },
  @{ Name = 'Cert Publishers'; Sid = "$domainSid-517" },
  @{ Name = 'Administrators'; Sid = 'S-1-5-32-544' },
  @{ Name = 'Account Operators'; Sid = 'S-1-5-32-548' },
  @{ Name = 'Server Operators'; Sid = 'S-1-5-32-549' },
  @{ Name = 'Print Operators'; Sid = 'S-1-5-32-550' },
  @{ Name = 'Backup Operators'; Sid = 'S-1-5-32-551' },
  @{ Name = 'DnsAdmins'; Sid = '' }
)
[pscustomobject]@{ s = 'groups'; TotalGroups = $total; AuditedGroups = $targets.Count } | ConvertTo-Json -Compress
foreach ($t in $targets) {
  $g = $null
  try {
    if ($t.Sid) { $g = Get-ADGroup -Identity $t.Sid -Properties Members }
    else { $g = Get-ADGroup -Filter "Name -eq 'DnsAdmins'" -Properties Members }
  } catch { $g = $null }
  if (-not $g) { continue }
  $members = @([string[]]$g.Members)
  $memberNames = @($members | ForEach-Object { ($_ -split ',')[0] -replace '^CN=','' } | Select-Object -First 15)
  [pscustomobject]@{ s = 'groups'; k = 'priv'; Name = $t.Name; LocalName = [string]$g.Name
    DirectMembers = $members.Count; MemberNames = $memberNames } | ConvertTo-Json -Compress -Depth 6
}
"""

_GPO_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$gpos = @(Get-ADObject -Filter 'objectClass -eq "groupPolicyContainer"' -Properties displayName)
$guids = @{}
foreach ($g in $gpos) {
  if ($g.DistinguishedName -match '^CN=\{([0-9A-Fa-f\-]{36})\},') {
    $guids[$Matches[1].ToLower()] = [string]$g.displayName
  }
}
$links = @(Get-ADObject -Filter { gPLink -like '*' } -Properties gPLink)
$linked = @{}
foreach ($l in $links) {
  foreach ($m in [regex]::Matches([string]$l.gPLink, '\{([0-9A-Fa-f\-]{36})\}')) {
    $linked[$m.Groups[1].Value.ToLower()] = $true
  }
}
$unlinked = @($guids.Keys | Where-Object { -not $linked.ContainsKey($_) })
$unlinkedNames = @($unlinked | ForEach-Object { $guids[$_] } | Sort-Object | Select-Object -First 10)
$ous = @(Get-ADOrganizationalUnit -Filter *)
[pscustomobject]@{ s = 'gpo'; Total = $gpos.Count; LinkedUnique = $linked.Count; Unlinked = $unlinked.Count
  OrganizationalUnits = $ous.Count; UnlinkedNames = $unlinkedNames } | ConvertTo-Json -Compress -Depth 6
"""

_TRUSTS_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$trusts = @(Get-ADTrust -Filter *)
[pscustomobject]@{ s = 'trusts'; Count = $trusts.Count } | ConvertTo-Json -Compress
$trusts | Select-Object -First 20 | ForEach-Object {
  [pscustomobject]@{ s = 'trusts'; k = 'trust'; Name = [string]$_.Name
    Direction = [string]$_.Direction; IntraForest = [int]$_.IntraForest
    SelectiveAuthentication = $_.SelectiveAuthentication } | ConvertTo-Json -Compress
}
"""

_MACHINE_SCRIPT = r"""
$ErrorActionPreference = 'Continue'
$os = Get-CimInstance Win32_OperatingSystem
$shares = @(Get-SmbShare -ErrorAction SilentlyContinue |
  Where-Object { $_.Name -in 'NETLOGON','SYSVOL' } | ForEach-Object { [string]$_.Name })
$services = @(Get-Service NTDS,Kdc,Netlogon -ErrorAction SilentlyContinue |
  ForEach-Object { "$($_.Name)=$($_.Status)" })
$ppl = $null
try { $ppl = [int](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name RunAsPPL -ErrorAction Stop).RunAsPPL } catch {}
$smb = $null
try { $smb = [int](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -Name RequireSecuritySignature -ErrorAction Stop).RequireSecuritySignature } catch {}
$lastPatch = $null
$hotfix = Get-HotFix -ErrorAction SilentlyContinue | Sort-Object InstalledOn -Descending | Select-Object -First 1
if ($hotfix -and $hotfix.InstalledOn) { $lastPatch = [long]((New-TimeSpan $hotfix.InstalledOn (Get-Date)).TotalDays) }
[pscustomobject]@{ s = 'machine'; OS = [string]$os.Caption; Version = [string]$os.Version; Build = [string]$os.BuildNumber
  UptimeDays = [long]((New-TimeSpan $os.LastBootUpTime (Get-Date)).TotalDays)
  Shares = $shares; Services = $services; RunAsPPL = $ppl; SmbServerSigning = $smb
  DaysSinceLastPatch = $lastPatch } | ConvertTo-Json -Compress -Depth 6
"""

SECTIONS = (
    ("domain", _DOMAIN_SCRIPT),
    ("dcs", _DCS_SCRIPT),
    ("replication", _REPLICATION_SCRIPT),
    ("users", _USERS_SCRIPT),
    ("groups", _GROUPS_SCRIPT),
    ("gpo", _GPO_SCRIPT),
    ("trusts", _TRUSTS_SCRIPT),
    ("machine", _MACHINE_SCRIPT),
)


def script_hash(script: str) -> str:
    return hashlib.sha256(script.encode("utf-8")).hexdigest()


def parse_output(records: list[Any], section: str) -> tuple[dict[str, Any] | None, dict[str, list[Any]], int]:
    """Group the JSON records of one section: summary first, then items by key."""
    summary: dict[str, Any] | None = None
    items: dict[str, list[Any]] = {}
    malformed = 0
    for record in records:
        if not isinstance(record, str):
            malformed += 1
            continue
        try:
            obj = json.loads(record)
        except ValueError:
            malformed += 1
            continue
        if not isinstance(obj, dict) or obj.get("s") != section:
            malformed += 1
            continue
        key = obj.pop("k", None)
        obj.pop("s", None)
        if key is None and summary is None:
            summary = obj
        elif key is None:
            malformed += 1
        else:
            items.setdefault(str(key), []).append(obj)
    return summary, items, malformed


def _finding(fid: str, severity: str, title: str, evidence: list[str], recommendation: str) -> dict[str, str | list[str]]:
    return {"id": fid, "severity": severity, "title": title, "evidence": evidence, "recommendation": recommendation}


def _number(summary: dict[str, Any] | None, key: str) -> int | None:
    if not isinstance(summary, dict):
        return None
    value = summary.get(key)
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _text(summary: dict[str, Any] | None, key: str) -> str | None:
    if not isinstance(summary, dict):
        return None
    value = summary.get(key)
    return value if isinstance(value, str) and value else None


def _old_os(os_name: str | None) -> str | None:
    if not os_name:
        return None
    if re.search(r"2008", os_name):
        return "critical"
    if re.search(r"2012", os_name):
        return "high"
    return None


def evaluate(data: dict[str, Any], sections_failed: list[dict[str, Any]], truncated: bool) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    domain = data.get("domain", {}).get("summary")
    if domain:
        reversible = _number(domain, "ReversibleEncryption")
        if reversible == 1:
            findings.append(_finding("AD-PWD-01", "high", "Cifrado reversible de contraseñas habilitado",
                ["La directiva de contraseñas predeterminada del dominio guarda las contraseñas con cifrado reversible."],
                "Desactivar 'Almacenar contraseñas con cifrado reversible' en la Default Domain Policy."))
        elif reversible is not None:
            findings.append(_finding("AD-PWD-01", "ok", "Cifrado reversible deshabilitado", [], ""))
        complexity = _number(domain, "ComplexityEnabled")
        if complexity == 0:
            findings.append(_finding("AD-PWD-02", "high", "Complejidad de contraseñas deshabilitada",
                ["La directiva predeterminada no exige complejidad."], "Habilitar la exigencia de complejidad."))
        elif complexity is not None:
            findings.append(_finding("AD-PWD-02", "ok", "Complejidad de contraseñas habilitada", [], ""))
        minimum = _number(domain, "MinPasswordLength")
        if minimum is not None:
            if minimum < 8:
                severity = "high"
            elif minimum < 12:
                severity = "medium"
            else:
                severity = "ok"
            findings.append(_finding("AD-PWD-03", severity, f"Longitud mínima de contraseña: {minimum}",
                [], "Se recomienda un mínimo de 12 caracteres o más (14+ en entornos de alto riesgo)."))
        history = _number(domain, "PasswordHistoryCount")
        if history is not None:
            findings.append(_finding("AD-PWD-04", "medium" if history < 5 else "ok",
                f"Historial de contraseñas: {history}", [], "Se recomienda un historial de al menos 5 (el valor típico es 24)."))
        lockout = _number(domain, "LockoutThreshold")
        if lockout == 0:
            findings.append(_finding("AD-PWD-05", "high", "No hay bloqueo de cuentas",
                ["LockoutThreshold = 0: los intentos fallidos nunca bloquean la cuenta."],
                "Configurar un umbral de bloqueo (típicamente 5-10 intentos)."))
        elif lockout is not None:
            findings.append(_finding("AD-PWD-05", "ok", f"Bloqueo de cuentas configurado ({lockout} intentos)", [], ""))
        max_age = _number(domain, "MaxPasswordAgeDays")
        if max_age == -1:
            findings.append(_finding("AD-PWD-06", "high", "Las contraseñas no caducan nunca (directiva de dominio)",
                [], "Definir una vigencia máxima de contraseñas o documentar el uso de fine-grained password policies."))
        elif max_age is not None and max_age > 730:
            findings.append(_finding("AD-PWD-06", "low", f"Vigencia máxima de contraseña muy extensa ({max_age} días)", [], ""))
        else:
            findings.append(_finding("AD-PWD-06", "ok", f"Vigencia máxima de contraseña definida ({max_age} días)", [], ""))
        if _number(domain, "RecycleBin") == 0:
            findings.append(_finding("AD-RB-01", "low", "Papelera de reciclaje de AD deshabilitada",
                [], "Habilitar la Active Directory Recycle Bin para recuperación de objetos borrados."))
        elif _number(domain, "RecycleBin") == 1:
            findings.append(_finding("AD-RB-01", "ok", "Papelera de reciclaje de AD habilitada", [], ""))
        mode = _text(domain, "DomainMode") or ""
        if mode and not re.search(r"201[6-9]|202[0-9]", mode):
            findings.append(_finding("AD-FL-01", "low", f"Nivel funcional del dominio: {mode}",
                [], "Evaluar la elevación del nivel funcional del dominio al admitirlo la infraestructura."))

    dcs = data.get("dcs", {})
    rows = dcs.get("items", {}).get("row", [])
    for row in rows:
        host_name = row.get("Host") or "?"
        os_name = row.get("OS")
        level = _old_os(os_name if isinstance(os_name, str) else None)
        if level:
            findings.append(_finding("AD-DC-01", level, f"Sistema operativo sin soporte en {host_name}",
                [f"{host_name}: {os_name} (versión {row.get('Version')})."],
                "Planificar la actualización o retirada del controlador de dominio."))
        elif isinstance(os_name, str):
            findings.append(_finding(f"AD-DC-01-{host_name}", "ok", f"{host_name}: {os_name}", [], ""))

    replication = data.get("replication", {}).get("summary")
    if replication:
        partners = _number(replication, "Partners")
        bind_errors = _number(replication, "BindErrors") or 0
        over48 = _number(replication, "Over48h") or 0
        over12 = _number(replication, "Over12h") or 0
        failures = _number(replication, "WithFailures") or 0
        if not partners and not bind_errors:
            findings.append(_finding("AD-REP-01", "info", "No se obtuvieron socios de replicación",
                ["El servidor puede no ser un controlador de dominio o repadmin no está disponible."],
                "Ejecutar la auditoría contra un controlador de dominio."))
        elif not partners and bind_errors:
            findings.append(_finding("AD-REP-01", "medium",
                f"La replicación no pudo verificarse ({bind_errors} vínculo(s) denegado(s))",
                ["repadmin reporta DsBind denegado para la identidad operadora."],
                "Repetir la verificación de replicación con una identidad con permisos de lectura de replicación."))
        elif over48:
            findings.append(_finding("AD-REP-01", "high", f"{over48} socia(s) de replicación sin éxito hace más de 48 h",
                [f"{item.get('Partner', '?')} ({item.get('Partition', '?')}) hace {item.get('HoursSince', '?')} h."
                 for item in data["replication"]["items"].get("stale", [])[:10]],
                "Investigar la replicación de Active Directory (repadmin /showrepl en el DC)."))
        elif over12:
            findings.append(_finding("AD-REP-01", "medium", f"{over12} socia(s) de replicación con más de 12 h de atraso", [], ""))
        else:
            findings.append(_finding("AD-REP-01", "ok", "Replicación al día (sin atrasos de más de 12 h)", [], ""))
        if failures:
            findings.append(_finding("AD-REP-02", "medium", f"{failures} socia(s) con intentos de replicación fallidos",
                [], "Revisar el estado de replicación y los eventos NTDS Frs/Dfsr."))

    users = data.get("users", {})
    usum = users.get("summary")
    uitems = users.get("items", {})
    if usum:
        not_req = _number(usum, "PasswordNotRequired") or 0
        if not_req:
            names = ", ".join(str(item.get("n", "?")) for item in uitems.get("pwd_not_required", [])[:15])
            findings.append(_finding("AD-USR-01", "high", f"{not_req} cuenta(s) activa(s) sin requisito de contraseña",
                [f"{names}{'…' if not_req > 15 else ''}"],
                "Quitar el flag 'Password not required' y forzar contraseña en el próximo inicio de sesión."))
        never_exp = _number(usum, "PasswordNeverExpires") or 0
        if never_exp:
            flagged = uitems.get("never_expires", [])
            admins = ", ".join(str(item.get("n", "?")) for item in flagged if item.get("a") == 1)
            severity = "high" if admins else "medium"
            detail = f" Cuentas privilegiadas (adminCount=1): {admins}." if admins else ""
            findings.append(_finding("AD-USR-02", severity, f"{never_exp} cuenta(s) activa(s) con contraseña que nunca caduca",
                [", ".join(str(item.get("n", "?")) for item in flagged[:15]) + ("…" if never_exp > 15 else ""), detail.strip()],
                "Revisar caso por caso: cuentas de servicio pueden requerir excepción documentada; el resto debe caducar."))
        stale180 = _number(usum, "Stale180") or 0
        stale90 = _number(usum, "Stale90") or 0
        if stale180:
            names = ", ".join(f"{item.get('n', '?')} ({item.get('d', '?')} d)" for item in uitems.get("stale", [])[:15])
            findings.append(_finding("AD-USR-03", "medium", f"{stale180} cuenta(s) activa(s) sin iniciar sesión hace más de 180 días",
                [names + ("…" if stale180 > 15 else "")],
                "Deshabilitar o eliminar cuentas inactivas tras verificar su titularidad."))
        elif stale90:
            findings.append(_finding("AD-USR-04", "low", f"{stale90} cuenta(s) activa(s) sin iniciar sesión hace más de 90 días", [], ""))
        never_logged = _number(usum, "NeverLoggedOn30d") or 0
        if never_logged:
            findings.append(_finding("AD-USR-05", "low", f"{never_logged} cuenta(s) creada(s) hace más de 30 días que nunca iniciaron sesión",
                [], "Confirmar si son cuentas pendientes de entrega o abandonadas."))
        locked = _number(usum, "LockedOut") or 0
        if locked:
            findings.append(_finding("AD-USR-06", "info", f"{locked} cuenta(s) bloqueada(s) por intentos fallidos en este momento",
                [], "Investigar si el bloqueo proviene de credenciales antiguas en servicios o equipos."))
        admin_count = _number(usum, "AdminCountEnabled")
        if admin_count:
            findings.append(_finding("AD-USR-07", "info", f"{admin_count} cuenta(s) activa(s) marcadas como privilegiadas (adminCount=1)",
                [], "Verificar que las cuentas marcadas estén protegidas por AdminSDHolder y su membresía sea mínima."))

    groups = data.get("groups", {})
    gsum = groups.get("summary")
    gitems = groups.get("items", {}).get("priv", [])
    for group in gitems:
        name = group.get("Name", "?")
        count = group.get("DirectMembers")
        members = group.get("MemberNames") or []
        if name == "Domain Admins" and count == 0:
            findings.append(_finding("AD-GRP-01", "high", "El grupo Domain Admins está vacío", [],
                "Verificar que la administración del dominio usa cuentas dedicadas apropiadas."))
        elif name == "Domain Admins" and isinstance(count, int) and count > 5:
            findings.append(_finding("AD-GRP-01", "medium", f"Domain Admins tiene {count} miembros directos",
                [", ".join(str(m) for m in members[:15])],
                "Reducir la membresía permanente al mínimo; usar cuentas de administración just-in-time."))
        elif name == "Domain Admins":
            findings.append(_finding("AD-GRP-01", "ok", f"Domain Admins con {count} miembros directos",
                [", ".join(str(m) for m in members[:15])], ""))
        elif name == "DnsAdmins" and isinstance(count, int) and count > 0:
            findings.append(_finding("AD-GRP-03", "info", f"DnsAdmins tiene {count} miembros",
                [", ".join(str(m) for m in members[:15])],
                "Los miembros de DnsAdmins pueden ejecutar código como SYSTEM en los DNS: mantener el grupo vacío o bajo control."))
        elif name == "DnsAdmins":
            findings.append(_finding("AD-GRP-03", "ok", "DnsAdmins está vacío", [], ""))
        elif count == 0:
            findings.append(_finding(f"AD-GRP-02-{name}", "ok", f"'{name}' sin miembros (privilegio mínimo)", [], ""))
        else:
            findings.append(_finding(f"AD-GRP-02-{name}", "info", f"'{name}' tiene {count} miembros",
                [", ".join(str(m) for m in members[:15])],
                "Verificar que cada miembro necesita la pertenencia al grupo."))
    if gsum:
        total = _number(gsum, "TotalGroups")
        if total is not None:
            findings.append(_finding("AD-GRP-04", "info", f"El dominio tiene {total} grupos; se auditaron los grupos privilegiados integrados", [], ""))

    gpo = data.get("gpo", {}).get("summary")
    if gpo:
        unlinked = _number(gpo, "Unlinked") or 0
        names = gpo.get("UnlinkedNames") or []
        if unlinked:
            findings.append(_finding("AD-GPO-01", "low", f"{unlinked} GPO(s) sin vínculos en Active Directory",
                [", ".join(str(n) for n in names[:10])],
                "Eliminar o archivar las GPO sin uso para mantener una base limpia."))
        else:
            findings.append(_finding("AD-GPO-01", "ok", "Todas las GPO tienen al menos un vínculo", [], ""))

    trusts = data.get("trusts", {})
    tsum = trusts.get("summary")
    titems = trusts.get("items", {}).get("trust", [])
    count = _number(tsum, "Count") if tsum else None
    if count == 0:
        findings.append(_finding("AD-TR-01", "ok", "El dominio no mantiene relaciones de confianza", [], ""))
    elif titems:
        external = [item for item in titems if item.get("IntraForest") == 0]
        if external:
            findings.append(_finding("AD-TR-01", "info",
                f"{len(external)} confianza(s) externa(s) o de bosque detectada(s)",
                [f"{item.get('Name', '?')} ({item.get('Direction', '?')})" for item in external[:10]],
                "Verificar el filtrado de SID en las confianzas externas y la necesidad real de cada una."))
        else:
            findings.append(_finding("AD-TR-01", "info", f"{count} confianza(s) dentro del mismo bosque", [],
                "Revisar periódicamente la lista de confianzas y su dirección."))

    machine = data.get("machine", {}).get("summary")
    if machine:
        shares = machine.get("Shares") or []
        missing = [name for name in ("NETLOGON", "SYSVOL") if name not in shares]
        if missing and _text(machine, "OS"):
            findings.append(_finding("AD-SRV-01", "high", f"El servidor no publica los recursos {', '.join(missing)}",
                [f"Recursos detectados: {', '.join(shares) or 'ninguno'}."],
                "Es esperable solo si el servidor no es controlador de dominio; verificar el estado de Netlogon y SYSVOL (dcdiag)."))
        services = machine.get("Services") or []
        down = [item for item in services if isinstance(item, str) and "=" in item and item.split("=", 1)[1] != "Running"]
        if down:
            findings.append(_finding("AD-SRV-02", "high", f"Servicios críticos no en ejecución: {', '.join(down)}",
                [], "Investigar el estado de los servicios de Active Directory."))
        patch = _number(machine, "DaysSinceLastPatch")
        if patch is not None:
            if patch > 180:
                findings.append(_finding("AD-SRV-03", "high", f"Sin parches hace {patch} días", [],
                    "Aplicar las actualizaciones de seguridad pendientes."))
            elif patch > 90:
                findings.append(_finding("AD-SRV-03", "medium", f"Sin parches hace {patch} días", [],
                    "Actualizar con la periodicidad del ciclo de parches mensual."))
            else:
                findings.append(_finding("AD-SRV-03", "ok", f"Parche más reciente aplicado hace {patch} días", [], ""))
        ppl = _number(machine, "RunAsPPL")
        if ppl == 0 or ppl is None:
            findings.append(_finding("AD-SRV-04", "low", "LSA Protection (RunAsPPL) no confirmado o deshabilitado",
                [], "Habilitar la protección LSA para dificultar el robo de credenciales en memoria."))
        else:
            findings.append(_finding("AD-SRV-04", "ok", "LSA Protection habilitada (RunAsPPL)", [], ""))
        smb = _number(machine, "SmbServerSigning")
        if smb == 0:
            findings.append(_finding("AD-SRV-05", "medium", "El servidor SMB no exige firma",
                [], "Exigir firma SMB en el servidor (directiva 'Server-sided SMB signing required')."))
        elif smb == 1:
            findings.append(_finding("AD-SRV-05", "ok", "Firma SMB exigida en el servidor", [], ""))

    if truncated:
        findings.append(_finding("AD-DATA-02", "medium",
            "Algunas salidas remotas se truncaron por los límites de stream",
            [], "Los datos del reporte pueden estar incompletos; ampliar max_stream_bytes del inventario y repetir."))
    for failed in sections_failed:
        evidence = [f"Estado: {failed.get('status', '?')}; causa: {failed.get('cause', '?')}."]
        if failed.get("error"):
            evidence.append(f"Error remoto: {failed['error']}")
        findings.append(_finding("AD-DATA-01", "medium",
            f"Sección sin datos: {failed.get('section', '?')}",
            evidence,
            "La auditoría está incompleta; resolver el acceso o la sección afectada y repetir."))

    order = {severity: index for index, severity in enumerate(SEVERITIES)}
    findings.sort(key=lambda item: (order.get(item["severity"], 99), item["id"]))
    return findings


def _cell(value: Any) -> str:
    text = "" if value is None else str(value)
    text = text.replace("|", "\\|").replace("\n", " ").replace("\r", " ").strip()
    return text if text else "-"


def _table(headers: list[str], rows: list[list[Any]]) -> list[str]:
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join(" --- " for _ in headers) + "|"]
    for row in rows:
        lines.append("| " + " | ".join(_cell(value) for value in row) + " |")
    return lines


def build_markdown(alias: str, hostname: str, data: dict[str, Any], findings: list[dict[str, Any]], started: datetime) -> str:
    counts = Counter(item["severity"] for item in findings)
    counts.setdefault("ok", 0)
    lines = [
        f"# Auditoría de Active Directory — {hostname}",
        "",
        f"- **Fecha:** {started.strftime('%Y-%m-%d %H:%M UTC')}",
        f"- **Objetivo:** alias `{alias}` ({hostname}) vía WinRM HTTPS con Kerberos",
        "- **Alcance:** Active Directory core (dominio, DCs, replicación, cuentas, grupos privilegiados, GPO, confianzas) más el estado local del servidor auditado.",
        "- **Método:** consultas de solo lectura con los permisos efectivos de la cuenta operadora; sin cambios en producción.",
        "",
        "## Resumen de hallazgos",
        "",
        *_table(["Severidad", "Cantidad"], [[ES[severity], counts.get(severity, 0)] for severity in SEVERITIES[:-1]]),
        "",
        "## Hallazgos",
    ]
    for severity in SEVERITIES[:-1]:
        items = [item for item in findings if item["severity"] == severity]
        lines += ["", f"### {ES[severity]} ({counts.get(severity, 0)})"]
        if not items:
            lines += ["", "Sin hallazgos en este nivel."]
            continue
        for item in items:
            lines += ["", f"- **[{item['id']}] {item['title']}**"]
            if item.get("evidence"):
                lines += [f"  - Evidencia: {text}" for text in item["evidence"] if text]
            if item.get("recommendation"):
                lines += [f"  - Recomendación: {item['recommendation']}"]
    ok_items = [item for item in findings if item["severity"] == "ok"]
    lines += ["", "## Aspectos correctos", ""]
    if ok_items:
        lines += [f"- **[{item['id']}] {item['title']}**" for item in ok_items]
    else:
        lines += ["No se verificó ningún control en estado correcto."]
    lines += ["", "## Datos recolectados"]

    domain = data.get("domain", {}).get("summary")
    if domain:
        lines += ["", "### Dominio", "", *_table(
            ["Propiedad", "Valor"],
            [[key, domain.get(key)] for key in ("NetBIOS", "FQDN", "Forest", "DomainMode", "ForestMode",
                "RecycleBin", "MinPasswordLength", "ComplexityEnabled", "PasswordHistoryCount",
                "ReversibleEncryption", "MaxPasswordAgeDays", "LockoutThreshold")])]
        lines += ["", "Bosque: dominios " + ", ".join(str(d) for d in domain.get("ForestDomains") or [])]
        lines += ["Catálogos globales: " + ", ".join(str(d) for d in domain.get("GlobalCatalogs") or [])]
    dcs = data.get("dcs", {})
    rows = dcs.get("items", {}).get("row", [])
    if rows:
        lines += ["", "### Controladores de dominio", "", *_table(
            ["Host", "Sistema operativo", "Versión", "Sitio", "GC", "RODC", "FSMO"],
            [[row.get("Host"), row.get("OS"), row.get("Version"), row.get("Site"),
                row.get("GlobalCatalog"), row.get("ReadOnly"), ", ".join(str(r) for r in row.get("FSMO") or [])]
                for row in rows])]
    replication = data.get("replication", {})
    if replication.get("summary"):
        summary = replication["summary"]
        lines += ["", "### Replicación", "", *_table(
            ["Socias", "Atraso > 12 h", "Atraso > 48 h", "Con fallos"],
            [[summary.get("Partners"), summary.get("Over12h"), summary.get("Over48h"), summary.get("WithFailures")]])]
        stale = replication.get("items", {}).get("stale", [])
        if stale:
            lines += ["", *_table(["Socia", "Partición", "Horas sin replicar", "Fallos"],
                [[_short_dn(item.get("Partner")), _short_dn(item.get("Partition"), 2), item.get("HoursSince"), item.get("Failures")] for item in stale])]
    usum = data.get("users", {}).get("summary")
    if usum:
        lines += ["", "### Cuentas", "", *_table(
            ["Total", "Activas", "Deshabilitadas", "Sin login >90 d", "Sin login >180 d",
                "Nunca iniciaron sesión", "Contraseña nunca caduca", "Sin requisito de contraseña",
                "Bloqueadas", "adminCount=1"],
            [[usum.get(key) for key in ("Total", "Enabled", "Disabled", "Stale90", "Stale180",
                "NeverLoggedOn30d", "PasswordNeverExpires", "PasswordNotRequired", "LockedOut", "AdminCountEnabled")]])]
    groups = data.get("groups", {})
    gitems = groups.get("items", {}).get("priv", [])
    if gitems:
        lines += ["", "### Grupos privilegiados", "", *_table(
            ["Grupo", "Miembros directos", "Miembros"],
            [[group.get("Name"), group.get("DirectMembers"), ", ".join(str(m) for m in group.get("MemberNames") or [])]
                for group in gitems])]
    gpo = data.get("gpo", {}).get("summary")
    if gpo:
        lines += ["", "### Directivas de grupo", "", *_table(
            ["GPO", "GPO vinculadas (únicas)", "GPO sin vínculo", "OUs"],
            [[gpo.get("Total"), gpo.get("LinkedUnique"), gpo.get("Unlinked"), gpo.get("OrganizationalUnits")]])]
        names = gpo.get("UnlinkedNames") or []
        if names:
            lines += ["", "GPO sin vínculo: " + ", ".join(str(n) for n in names)]
    trusts = data.get("trusts", {})
    titems = trusts.get("items", {}).get("trust", [])
    if titems:
        lines += ["", "### Confianzas", "", *_table(
            ["Nombre", "Dirección", "Mismo bosque", "Auth. selectiva"],
            [[item.get("Name"), item.get("Direction"), item.get("IntraForest"), item.get("SelectiveAuthentication")]
                for item in titems])]
    elif trusts.get("summary"):
        lines += ["", "### Confianzas", "", "El dominio no mantiene relaciones de confianza."]
    machine = data.get("machine", {}).get("summary")
    if machine:
        lines += ["", "### Estado del servidor auditado", "", *_table(
            ["Sistema operativo", "Build", "Uptime (días)", "Recursos", "Servicios", "RunAsPPL", "Firma SMB", "Días sin parches"],
            [[machine.get("OS"), machine.get("Build"), machine.get("UptimeDays"),
                ", ".join(str(s) for s in machine.get("Shares") or []) or "-",
                ", ".join(str(s) for s in machine.get("Services") or []) or "-",
                machine.get("RunAsPPL"), machine.get("SmbServerSigning"), machine.get("DaysSinceLastPatch")]])]
    lines += [
        "",
        "## Metodología y limitaciones",
        "",
        "- Se ejecutaron consultas de solo lectura de PowerShell (cmdlets `Get-*` y `repadmin.exe /showrepl`) sobre WinRM HTTPS con Kerberos, dentro de los permisos efectivos de la identidad operadora.",
        "- La membresía de grupos es directa (no se expanden grupos anidados).",
        "- 'Último inicio de sesión' usa `LastLogonDate`, que se replica con tolerancia de hasta 14 días.",
        "- Los umbrales (longitud mínima 12, parches 90/180 días, replicación 12/48 h, etc.) son puntos de partida habituales; ajústelos a la línea de base del entorno.",
        "- Los listados de cuentas y nombres provienen del propio directorio; trate este documento como información sensible y guárdelo fuera de los repositorios de código.",
        "",
    ]
    return "\n".join(lines)


def _short_dn(value: Any, parts: int = 1) -> Any:
    if not isinstance(value, str):
        return value
    pieces = [piece for piece in value.split(",") if piece]
    return ",".join(pieces[-parts:]) if pieces else value


_SEV_CLASS = {"Críticos": "sev-critical", "Altos": "sev-high", "Medios": "sev-medium", "Bajos": "sev-low", "Informativos": "sev-info"}


def markdown_to_html(markdown: str, title: str) -> str:
    """Render the report's Markdown subset into a standalone HTML document."""
    out: list[str] = [
        "<!DOCTYPE html>", '<html lang="es">', "<head>", '<meta charset="utf-8">',
        f"<title>{html.escape(title)}</title>", "<style>",
        "body{font-family:system-ui,Segoe UI,sans-serif;margin:2rem auto;max-width:60rem;padding:0 1rem;color:#1c2733;line-height:1.5}",
        "h1{font-size:1.6rem}h2{border-bottom:1px solid #cfd8e3;padding-bottom:.2rem;margin-top:2rem}h3{margin-top:1.4rem}",
        "table{border-collapse:collapse;margin:.6rem 0}th,td{border:1px solid #cfd8e3;padding:.25rem .6rem;text-align:left}",
        "th{background:#eef2f7}li{margin:.2rem 0}ul{padding-left:1.4rem}",
        "code{background:#eef2f7;padding:.05rem .3rem;border-radius:.2rem}",
        ".sev-critical{color:#8a1c1c}.sev-high{color:#a3320e}.sev-medium{color:#8a6d1c}",
        ".sev-low{color:#2f5e8a}.sev-info{color:#446}",
        "</style>", "</head>", "<body>",
    ]
    lines = markdown.splitlines()
    index = 0
    while index < len(lines):
        line = lines[index]
        if not line.strip():
            index += 1
            continue
        match = re.match(r"(#{1,4})\s+(.*)", line)
        if match:
            level = len(match.group(1))
            text = _inline(match.group(2))
            css = ""
            if level == 3:
                css = next((f' class="{cls}"' for word, cls in _SEV_CLASS.items() if word in match.group(2)), "")
            out.append(f"<h{level}{css}>{text}</h{level}>")
            index += 1
            continue
        if line.lstrip().startswith("|"):
            block: list[str] = []
            while index < len(lines) and lines[index].lstrip().startswith("|"):
                block.append(lines[index])
                index += 1
            out.extend(_table_html(block))
            continue
        if re.match(r"\s*- ", line):
            block = []
            while index < len(lines) and re.match(r"\s*- ", lines[index]):
                block.append(lines[index])
                index += 1
            out.extend(_list_html(block))
            continue
        paragraph: list[str] = []
        while index < len(lines) and lines[index].strip() and not re.match(r"(#|\||\s*- )", lines[index]):
            paragraph.append(lines[index])
            index += 1
        out.append(f"<p>{_inline(' '.join(paragraph))}</p>")
    out.append("</body></html>")
    return "\n".join(out)


def _table_html(block: list[str]) -> list[str]:
    rows = []
    for line in block:
        cells = re.split(r"(?<!\\)\|", line.strip().strip("|"))
        if all(re.fullmatch(r"[\s:\-]*", cell) for cell in cells):
            continue
        rows.append([_inline(cell.replace("\\|", "|").strip()) for cell in cells])
    if not rows:
        return []
    head, *body = rows
    out = ["<table>", "<tr>" + "".join(f"<th>{cell}</th>" for cell in head) + "</tr>"]
    out += ["<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in body]
    out.append("</table>")
    return out


def _list_html(block: list[str]) -> list[str]:
    out: list[str] = []
    stack: list[int] = []
    for line in block:
        indent = len(line) - len(line.lstrip(" "))
        text = _inline(re.sub(r"^\s*- ", "", line))
        while stack and stack[-1] > indent:
            out.append("</ul>")
            stack.pop()
        if not stack or stack[-1] < indent:
            out.append("<ul>")
            stack.append(indent)
        out.append(f"<li>{text}</li>")
    while stack:
        out.append("</ul>")
        stack.pop()
    return out


def _inline(text: str) -> str:
    escaped = html.escape(text, quote=False)
    escaped = re.sub(r"`([^`]+)`", r"<code>\1</code>", escaped)
    escaped = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", escaped)
    return escaped


def run(alias: str, host: Any, timeout: int | None, output: Path | None, response: dict[str, Any], audit_fd: int, execute: Any) -> dict[str, Any]:
    """Run every audit section through the connector, then write the reports."""
    from .execution import result as execution_result

    started = datetime.now(UTC)
    stamp = started.strftime("%Y%m%d-%H%M%S")
    base = Path(output) if output else Path("audit-reports") / f"{alias}-{stamp}"
    data: dict[str, Any] = {}
    sections_failed: list[dict[str, Any]] = []
    truncated_flags: list[bool] = []
    for name, script in SECTIONS:
        section_response = execution_result("started", alias, str(uuid4()))
        from .audit import record

        record(audit_fd, "audit", section_response, script_hash(script), start=True)
        section_response = execute(alias, host, script, timeout)
        record(audit_fd, "audit", section_response, script_hash(script))
        truncated_flags.append(bool(section_response["metadata"].get("truncated")))
        if section_response["status"] == "success":
            summary, items, malformed = parse_output(section_response["output"], name)
            if summary is None:
                sections_failed.append({"section": name, "status": "success", "cause": "no_data"})
            else:
                data[name] = {"summary": summary, "items": items}
                if malformed:
                    sections_failed.append({"section": name, "status": "success", "cause": f"{malformed}_malformed_records"})
        else:
            message = section_response["errors"][0].get("message") if section_response["errors"] else None
            sections_failed.append({
                "section": name, "status": section_response["status"],
                "cause": section_response["metadata"].get("cause"),
                "error": message[:300] if message else None,
            })
        if section_response["status"] in ("timeout", "remote_state_unknown"):
            # Keep the overall deadline honest: stop collecting further sections.
            break
    if not data:
        cause = sections_failed[0]["cause"] if sections_failed else "no_data"
        response["status"] = "powershell_error"
        response["metadata"].update(cause=cause, sections_failed=sections_failed)
        return response
    findings = evaluate(data, sections_failed, any(truncated_flags))
    hostname = _text(data.get("domain", {}).get("summary"), "FQDN") or (host.hostname if hasattr(host, "hostname") else alias)
    markdown = build_markdown(alias, hostname, data, findings, started)
    html_text = markdown_to_html(markdown, f"Auditoría de Active Directory — {hostname}")
    base.mkdir(parents=True, exist_ok=True)
    for name, content in (("report.md", markdown), ("report.html", html_text), ("raw.json", json.dumps(
        {"host": hostname, "alias": alias, "started": started.isoformat(), "data": data, "findings": findings},
        ensure_ascii=True, indent=1)) ):
        path = base / name
        path.write_text(content, encoding="utf-8")
        path.chmod(0o600)
    counts = Counter(item["severity"] for item in findings)
    response["status"] = "success"
    response["output"] = [{
        "alias": alias, "host": hostname, "sections": [name for name, _ in SECTIONS if name in data],
        "findings": dict(counts), "reports": {"markdown": str(base / "report.md"), "html": str(base / "report.html")},
    }]
    response["metadata"].update(
        sections_failed=sections_failed,
        reports={"markdown": str(base / "report.md"), "html": str(base / "report.html"), "raw": str(base / "raw.json")},
        findings_by_severity=dict(counts),
    )
    return response
