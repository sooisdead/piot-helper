"""Проверка политик Windows Firewall и точечные правила для служб ЕСМ."""
import hashlib
import json
import os
import re
from pathlib import Path

from . import fixes

PORTS = (443, 19100, 19101)
PREFIX = "PIoTHelper-ESM-"
SERVICE = re.compile(r"esm-(?:cm(?:-.*)?|orchestrator)", re.I)
SERVICE_EXE = re.compile(r'^\s*(?:"([^"]+\.exe)"|(.+?\.exe)(?=\s|$))', re.I)

SNAPSHOT = """
$services = @(Get-CimInstance Win32_Service | Where-Object { $_.Name -like 'esm-*' } |
    Select-Object Name, PathName)
if (!$services) { '{"services":[],"profiles":[],"rules":[]}'; return }
$profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore | Select-Object Name,
    @{n='Enabled';e={[string]$_.Enabled}}, @{n='Outbound';e={[string]$_.DefaultOutboundAction}},
    @{n='LocalRules';e={[string]$_.AllowLocalFirewallRules}})
$rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Outbound -Enabled True |
    Where-Object { $_.Action -eq 'Block' -or $_.Name -like 'PIoTHelper-ESM-*' } | ForEach-Object {
        $rule = $_
        $app = $rule | Get-NetFirewallApplicationFilter
        $port = $rule | Get-NetFirewallPortFilter
        [pscustomobject]@{
            Name = $rule.Name; Label = $rule.DisplayName; Profile = [string]$rule.Profile;
            Action = [string]$rule.Action; Program = $app.Program;
            Protocol = [string]$port.Protocol; Ports = @($port.RemotePort)
        }
    })
@{services=$services;profiles=$profiles;rules=$rules} | ConvertTo-Json -Compress -Depth 6
"""

ADD_RULE = """
$item = $env:PIOT_ARG | ConvertFrom-Json
$existing = Get-NetFirewallRule -PolicyStore PersistentStore -Name $item.name -ErrorAction SilentlyContinue
if ($existing) { throw 'A local rule with this name exists. Check its settings in Windows Firewall.' }
New-NetFirewallRule -PolicyStore PersistentStore -Name $item.name -DisplayName $item.name `
    -Description 'PIoTHelper: ESM outbound TCP 443, 19100, 19101' -Direction Outbound -Action Allow `
    -Enabled True -Profile $item.profile -Program $item.exe -Protocol TCP -RemotePort @($item.ports) | Out-Null
Get-NetFirewallRule -PolicyStore ActiveStore -Enabled True -Name $item.name | Out-Null
"""


def _snapshot() -> dict:
    return json.loads(fixes.ps(SNAPSHOT))


def _program(value: str) -> str:
    return os.path.normcase(os.path.normpath(os.path.expandvars(value)))


def _service_programs(state: dict) -> set[str]:
    programs = set()
    for service in state["services"]:
        if not SERVICE.fullmatch(service["Name"]):
            continue
        match = SERVICE_EXE.match(service.get("PathName") or "")
        if match:
            path = Path(os.path.expandvars(match.group(1) or match.group(2)))
            if path.is_absolute() and path.is_file() and not path.is_relative_to(Path(os.environ.get("SystemRoot", r"C:\Windows"))):
                programs.add(_program(str(path)))
    return programs


def _rule_name(exe: str, profile: str) -> str:
    return PREFIX + profile + "-" + hashlib.sha256(exe.encode("utf-8")).hexdigest()[:16]


def _ports_overlap(specs: list[str]) -> bool:
    for spec in map(str, specs):
        if spec == "Any":
            return True
        match = re.fullmatch(r"(\d+)(?:-(\d+))?", spec)
        if match:
            low, high = map(int, (match.group(1), match.group(2) or match.group(1)))
            if any(low <= port <= high for port in PORTS):
                return True
    return False


def _has_allow(state: dict, exe: str, profile: str) -> bool:
    name = _rule_name(exe, profile)
    return any(r["Name"] == name and r["Action"] == "Allow" and r["Program"]
               and _program(r["Program"]) == exe and r["Protocol"] == "TCP"
               and set(map(str, r["Ports"])) == set(map(str, PORTS)) and r["Profile"] == profile for r in state["rules"])


def audit(state: dict) -> list[tuple[str, str, str, tuple[str, str] | None]]:
    programs = _service_programs(state)
    if not programs:
        return [("info", "Windows Firewall: файлы служб ЕСМ не найдены",
                 "Проверка привязки правил станет доступна после установки служб ЕСМ.", None)]
    findings = []
    for exe in sorted(programs):
        for profile in state["profiles"]:
            name = profile["Name"]
            if profile["Enabled"] != "True":
                continue
            blocks = [r["Label"] for r in state["rules"]
                      if r["Action"] == "Block"
                      and (r["Program"] == "Any" or (r["Program"] and _program(r["Program"]) == exe))
                      and (r["Profile"] == "Any" or name in r["Profile"].replace(" ", "").split(","))
                      and r["Protocol"] in ("Any", "TCP", "6") and _ports_overlap(r["Ports"])]
            label = f"{Path(exe).name}, {name}"
            if blocks:
                findings.append(("warn", f"Windows Firewall: возможна блокировка ЕСМ ({label})",
                                 f"{exe}\nПроверьте адреса и ограничения блокирующих правил: " + ", ".join(blocks), None))
                continue
            if profile["Outbound"] != "Block":
                continue
            if _has_allow(state, exe, name):
                findings.append(("ok", f"Windows Firewall: правило ЕСМ активно ({label})", exe, None))
            elif profile["LocalRules"] == "False":
                findings.append(("warn", f"Windows Firewall: исходящие ЕСМ управляются политикой ({label})",
                                 f"{exe}\nПрофиль блокирует исходящие по умолчанию и не применяет локальные правила. "
                                 "Попросите администратора проверить исходящие разрешения для TCP 443, 19100 и 19101.", None))
            else:
                findings.append(("warn", f"Windows Firewall: проверьте исходящие разрешения ЕСМ ({label})",
                                 f"{exe}\nПрофиль блокирует исходящие по умолчанию. Если действующего разрешения для "
                                 "ЕСМ нет, добавьте правило для TCP 443, 19100 и 19101.", (exe, name)))
    return findings or [("info", "Windows Firewall: исходящий запрет для ЕСМ не обнаружен",
                         "Проверены профили Windows Firewall. Фактическую доступность серверов показывает проверка внешних адресов.", None)]


def check() -> list[tuple[str, str, str, tuple[str, str] | None]]:
    return audit(_snapshot())


def allow(exe: str, profile: str) -> str:
    def run():
        name = _rule_name(exe, profile)
        state = _snapshot()
        if (exe, profile) not in [f[3] for f in audit(state)]:
            if _has_allow(state, exe, profile):
                return f"Правило {name} уже активно. Повторите проверку внешних адресов."
            raise RuntimeError("Условия изменились. Запустите диагностику Windows Firewall повторно.")
        data = {"name": name, "exe": exe, "profile": profile, "ports": PORTS}
        fixes.ps(ADD_RULE, json.dumps(data))
        return f"Добавлено правило {name}. Повторите проверку внешних адресов и установку КК в ЕСМ."

    return fixes._do("исходящее правило Windows Firewall для ЕСМ", run)
