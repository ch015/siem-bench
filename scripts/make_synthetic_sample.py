"""Generate the synthetic sample in examples/sample/ (deterministic, offline).

The records imitate the *layout* of OTRF Security-Datasets records (three
collector layouts, see DESIGN.md §4.1.1) but every value is invented:
hosts use the reserved ``example.test`` domain, addresses come from the
documentation ranges 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
(RFC 5737) and 2001:db8::/32 (RFC 3849), SIDs and GUIDs are random.

    uv run python scripts/make_synthetic_sample.py
"""

from __future__ import annotations

import json
import random
import uuid
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "examples/sample"
SEED = 20261129
SYSMON_GUID = "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"
SECURITY_GUID = "{54849625-5478-4994-A5BA-3E3B0328C30D}"
IMAGES = [
    r"C:\Windows\System32\cmd.exe",
    r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
    r"C:\Windows\System32\rundll32.exe",
    r"C:\Program Files\ExampleVendor\agent.exe",
    r"C:\Users\alice\AppData\Local\Temp\tool.exe",
]
PARENTS = [r"C:\Windows\explorer.exe", r"C:\Windows\System32\services.exe", r"C:\Windows\System32\svchost.exe"]


class Gen:
    def __init__(self, rng: random.Random, host: str, domain: str, layout: str) -> None:
        self.rng, self.host, self.domain, self.layout = rng, host, domain, layout
        self.record = rng.randrange(10000, 90000)
        self.t = 1_780_000_000 + rng.randrange(0, 86400)

    def guid(self) -> str:
        return "{" + str(uuid.UUID(int=self.rng.getrandbits(128))) + "}"

    def sid(self) -> str:
        return f"S-1-5-21-{self.rng.randrange(10**9, 4 * 10**9)}-{self.rng.randrange(10**9, 4 * 10**9)}-{self.rng.randrange(10**9, 4 * 10**9)}-{self.rng.randrange(1000, 2000)}"

    def hexhash(self, n: int) -> str:
        return "".join(self.rng.choice("0123456789ABCDEF") for _ in range(n))

    def times(self) -> tuple[str, str, str]:
        self.t += self.rng.randrange(1, 30)
        ms = self.rng.randrange(0, 1000)
        import datetime as dt

        d = dt.datetime.fromtimestamp(self.t, dt.UTC)
        utc = d.strftime("%Y-%m-%d %H:%M:%S") + f".{ms:03d}"
        iso = d.strftime("%Y-%m-%dT%H:%M:%S") + f".{ms:03d}Z"
        local = (d - dt.timedelta(hours=4)).strftime("%Y-%m-%d %H:%M:%S")
        return utc, iso, local

    def envelope(self, provider: str, guid: str, channel: str, eid: int, task: int, version: int) -> dict:
        utc, iso, local = self.times()
        self.record += 1
        base = {"EventID": str(eid), "Channel": channel, "ProviderGuid": guid, "Task": str(task), "@timestamp": iso}
        if self.layout == "nxlog":
            base.update({
                "SourceName": provider, "Hostname": self.host, "@version": "1", "EventReceivedTime": local, "EventTime": local,
                "EventType": "INFO" if provider.endswith("Sysmon") else "AUDIT_SUCCESS", "ExecutionProcessID": str(self.rng.randrange(400, 9000)),
                "ThreadID": str(self.rng.randrange(400, 9000)), "Keywords": "-9223372036854775808", "OpcodeValue": "0", "RecordNumber": str(self.record),
                "Severity": "INFO", "SeverityValue": "2", "SourceModuleName": "eventlog", "SourceModuleType": "im_msvistalog",
                "Version": str(version), "host": "collector.example.test", "port": str(self.rng.randrange(40000, 65000)), "tags": "['syntheticDataset']",
            })
            if provider.endswith("Sysmon"):
                base.update({"UserID": "S-1-5-18", "AccountName": "SYSTEM", "AccountType": "User", "Domain": "NT AUTHORITY"})
        elif self.layout == "other":
            base.update({"SourceName": provider, "Hostname": self.host, "Level": "4" if provider.endswith("Sysmon") else "0", "TimeCreated": iso, "Keywords": "0x8000000000000000"})
        else:  # "mordor" layout with native System names
            base.update({
                "ProviderName": provider, "Computer": self.host, "EventRecordID": str(self.record), "ProcessID": str(self.rng.randrange(400, 9000)),
                "ThreadID": str(self.rng.randrange(400, 9000)), "Keywords": "-9223372036854775808", "Opcode": "0", "Version": str(version),
                "EventReceivedTime": local, "EventTime": local, "SourceModuleName": "eventlog", "SourceModuleType": "im_msvistalog",
                "host": "collector.example.test", "port": str(self.rng.randrange(40000, 65000)), "type": "nxlog-synthetic", "@version": "1",
            })
        base["Message"] = f"Synthetic event {eid} (rendered message text)"
        return base, utc

    def user(self) -> str:
        return self.rng.choice([f"{self.domain}\\alice", f"{self.domain}\\bob", "NT AUTHORITY\\SYSTEM"])

    def sysmon_common(self, eid: int, task: int, version: int) -> tuple[dict, str]:
        r, utc = self.envelope("Microsoft-Windows-Sysmon", SYSMON_GUID, "Microsoft-Windows-Sysmon/Operational", eid, task, version)
        r.update({"UtcTime": utc, "RuleName": "-", "ProcessGuid": self.guid(), "Image": self.rng.choice(IMAGES)})
        if self.layout != "mordor":
            r["ProcessId"] = str(self.rng.randrange(400, 9000))
        if self.layout != "nxlog" or eid in (1, 3):
            r["User"] = self.user()
        return r, utc

    def sysmon_1(self) -> dict:
        r, _ = self.sysmon_common(1, 1, 5)
        img = r["Image"]
        r.update({
            "CommandLine": f'"{img}" /c echo synthetic', "CurrentDirectory": "C:\\Users\\alice\\", "FileVersion": "10.0.1 (synthetic)",
            "Description": "Synthetic binary", "Product": "Synthetic Product", "Company": "Example Corp", "OriginalFileName": img.rsplit("\\", 1)[1],
            "Hashes": f"SHA1={self.hexhash(40)},MD5={self.hexhash(32)},SHA256={self.hexhash(64)},IMPHASH={self.hexhash(32)}",
            "IntegrityLevel": self.rng.choice(["Medium", "High", "System"]), "LogonGuid": self.guid(), "LogonId": hex(self.rng.randrange(1000, 10**6)),
            "TerminalSessionId": str(self.rng.randrange(0, 3)), "ParentProcessGuid": self.guid(), "ParentProcessId": str(self.rng.randrange(400, 9000)),
            "ParentImage": self.rng.choice(PARENTS), "ParentCommandLine": "C:\\Windows\\explorer.exe",
        })
        if self.layout == "other":
            r["ParentUser"] = self.user()
        return r

    def sysmon_3(self) -> dict:
        r, _ = self.sysmon_common(3, 3, 5)
        v6 = self.rng.random() < 0.3
        src = "2001:db8::10" if v6 else f"192.0.2.{self.rng.randrange(2, 250)}"
        dst = "2001:db8::53" if v6 else f"198.51.100.{self.rng.randrange(2, 250)}"
        r.update({
            "Protocol": self.rng.choice(["tcp", "udp"]), "Initiated": self.rng.choice(["true", "false"]), "SourceIsIpv6": str(v6).lower(),
            "SourceIp": src, "SourceHostname": self.host, "SourcePort": str(self.rng.randrange(1024, 65535)), "SourcePortName": "-",
            "DestinationIsIpv6": str(v6).lower(), "DestinationIp": dst, "DestinationHostname": "-", "DestinationPort": self.rng.choice(["53", "443", "445"]),
            "DestinationPortName": self.rng.choice(["-", "domain", "https"]),
        })
        return r

    def sysmon_11(self) -> dict:
        r, utc = self.sysmon_common(11, 11, 2)
        r.update({"TargetFilename": self.rng.choice([r"C:\Users\alice\AppData\Local\Temp\payload.dat", r"C:\Windows\Temp\setup.log", r"C:\ProgramData\Example\cache"]), "CreationUtcTime": utc})
        return r

    def sysmon_13(self) -> dict:
        r, _ = self.sysmon_common(13, 13, 2)
        if self.layout == "nxlog":
            r["EventTypeOrignal"] = r["EventType"]
        r["EventType"] = "SetValue"
        r.update({"TargetObject": self.rng.choice([r"HKLM\SOFTWARE\Example\Settings\Enabled", r"HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Run\Updater"]),
                  "Details": self.rng.choice(["DWORD (0x00000001)", r"C:\Users\alice\AppData\Local\Temp\tool.exe", "Binary Data"])})
        return r

    def security_4688(self) -> dict:
        r, _ = self.envelope("Microsoft-Windows-Security-Auditing", SECURITY_GUID, "Security", 4688, 13312, 2)
        img = self.rng.choice(IMAGES)
        r.update({
            "NewProcessId": hex(self.rng.randrange(400, 9000)), "NewProcessName": img, "CommandLine": f'"{img}" -synthetic',
            "TokenElevationType": self.rng.choice(["%%1936", "%%1937", "%%1938"]), "MandatoryLabel": self.rng.choice(["S-1-16-8192", "S-1-16-12288", "S-1-16-16384"]),
            "ProcessId": hex(self.rng.randrange(400, 9000)), "ParentProcessName": self.rng.choice(PARENTS),
            "SubjectUserSid": self.sid(), "SubjectUserName": "alice", "SubjectDomainName": self.domain, "SubjectLogonId": hex(self.rng.randrange(1000, 10**6)),
            "TargetUserSid": "S-1-0-0", "TargetUserName": "-", "TargetDomainName": "-", "TargetLogonId": "0x0",
        })
        return r

    def security_4624(self) -> dict:
        r, _ = self.envelope("Microsoft-Windows-Security-Auditing", SECURITY_GUID, "Security", 4624, 12544, 2)
        network = self.rng.random() < 0.6
        r.update({
            "SubjectUserSid": "S-1-0-0" if network else "S-1-5-18", "SubjectUserName": "-" if network else self.host.split(".")[0].upper() + "$",
            "SubjectDomainName": "-" if network else self.domain, "SubjectLogonId": "0x0" if network else "0x3e7",
            "TargetUserSid": self.sid(), "TargetUserName": self.rng.choice(["alice", "bob", "svc-backup"]), "TargetDomainName": self.domain,
            "TargetLogonId": hex(self.rng.randrange(10**5, 10**7)), "LogonType": "3" if network else self.rng.choice(["2", "10"]),
            "LogonProcessName": "Kerberos" if network else "User32", "AuthenticationPackageName": self.rng.choice(["Kerberos", "NTLM", "Negotiate"]),
            "WorkstationName": "-" if network else self.host.split(".")[0].upper(), "LogonGuid": self.guid(), "TransmittedServices": "-",
            "LmPackageName": "-", "KeyLength": "0", "ProcessId": "0x0" if network else hex(self.rng.randrange(400, 9000)),
            "ProcessName": "-" if network else r"C:\Windows\System32\svchost.exe", "IpAddress": f"203.0.113.{self.rng.randrange(2, 250)}" if network else "-",
            "IpPort": str(self.rng.randrange(1024, 65535)) if network else "-", "ImpersonationLevel": "%%1833", "RestrictedAdminMode": "-",
            "TargetOutboundUserName": "-", "TargetOutboundDomainName": "-", "VirtualAccount": "%%1843", "TargetLinkedLogonId": "0x0", "ElevatedToken": "%%1842",
        })
        return r

    def unscored(self) -> dict:
        if self.rng.random() < 0.5:
            r, _ = self.sysmon_common(10, 10, 3)
            r.update({"SourceImage": r.pop("Image"), "TargetImage": r"C:\Windows\System32\lsass.exe", "GrantedAccess": "0x1010", "CallTrace": "C:\\Windows\\SYSTEM32\\ntdll.dll+9c584"})
            return r
        r, _ = self.envelope("Microsoft-Windows-Security-Auditing", SECURITY_GUID, "Security", 4658, 12800, 0)
        r.update({"SubjectUserSid": "S-1-5-18", "SubjectUserName": "SYSTEM", "HandleId": "0x1a4", "ProcessName": r"C:\Windows\System32\svchost.exe"})
        return r


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    for old in OUT.glob("synthetic-*.jsonl"):
        old.unlink()
    rng = random.Random(SEED)
    layouts = ["nxlog", "other", "mordor", "nxlog", "other", "mordor"]
    for i, layout in enumerate(layouts):
        letter = "abcdef"[i]
        g = Gen(rng, f"ws{i + 1:02d}.lab{letter}.example.test", f"LAB{letter.upper()}", layout)
        rows = []
        for _ in range(3):
            rows += [g.sysmon_1(), g.sysmon_3(), g.sysmon_11(), g.sysmon_13(), g.security_4688(), g.security_4624()]
        rows += [g.unscored(), g.unscored()]
        path = OUT / f"synthetic-{letter}.jsonl"
        with open(path, "w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n")
        print(f"wrote {path.name} ({len(rows)} records, layout {layout})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
