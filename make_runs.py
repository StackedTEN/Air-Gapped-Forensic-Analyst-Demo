"""The second collections that the demo's "Collect memory" button opens.

In the real tool the button starts the collector for one host, and the package it brings back opens as that host's
second collection. A public page has no host behind it, so this file writes the packages such a run would bring for the
three hosts of the SYNTHETIC sample case: made-up evidence in the collector's own format. The real engine then reads
them like any other package, and what it says about them is what the demo shows. No finding is written here.

`packages(tool, out)` gives {(host, check): folder} for every choice the button offers.
"""
import hashlib, importlib.util, json, shutil, struct, sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

CHECKS = {"map": (120, 0, False), "read": (120, 300, False), "read_not_lsass": (120, 300, True)}      # the same as afa/collecting.py; build_demo.py compares them
NOW = "2026-05-02T14:05:00Z"          # when the made-up second run took place, after the case was collected at 10:30
W = "C:\\Windows\\System32\\"
FAKE = "C:\\Users\\Public\\svchost.exe"
POWERSHELL = W + "WindowsPowerShell\\v1.0\\powershell.exe"
RWX, RX = "execute/read/write", "execute/read"
KERNEL_OBJECT = "{0CCE921F-69AE-11D9-BED3-505054503030}"
MIB = 1 << 20


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def region(base, size, like, protect=RWX):
    return {"base": base, "size": size, "protect": protect, "like": like}


def change(file, function, rva, length=6):
    """One function of a loaded file whose first bytes differ from the file on disk."""
    base = 0x7FF99C200000
    return {"path": W + file, "base": hex(base), "main": False, "header": "same", "header_differs": [], "pages_changed": 1, "pages_compared": 1, "bytes_changed": length, "longest": length,
            "changes": 1, "described": 1, "unreadable": 0, "windows_own": None, "threads": [], "runnable_data": [], "complete": True, "note": "",
            "runs": [{"rva": hex(rva), "address": hex(base + rva), "length": length, "bytes": length, "function": function, "jumps_to": "", "jumps_to_file": ""}]}


# What runs on each host at the second collection. The programs of the first one are still there. What is new is said here.
# main: what lies where Windows says the process's own program is. thread: starts in a region no file explains.
HOSTS = {
    "WEB-01": {"dir": "web-01", "lsass": 612, "holders": [("svchost.exe", 3320, FAKE, "0x1010")], "ppl": None, "wdigest": "1", "processes": [
        {"pid": 700, "name": "explorer.exe", "path": "C:\\Windows\\explorer.exe", "created": "2026-05-02T08:00:00Z", "loaded": 212},
        {"pid": 2104, "name": "powershell.exe", "path": POWERSHELL, "created": "2026-05-02T09:12:00Z", "loaded": 96, "net": True, "changed": [change("amsi.dll", "AmsiScanBuffer", 0x3860)],
         "regions": [region("0x7ff9a1200000", 393216, "other", RX), region("0x7ff9a1300000", 65536, "other")]},
        {"pid": 3320, "name": "svchost.exe", "path": FAKE, "created": "2026-05-02T09:12:30Z", "loaded": 41, "thread": 3388, "regions": [region("0x1f0000", 262144, "program file, first mark erased")]}]},
    "DB-02": {"dir": "db-02", "lsass": 640, "holders": [], "ppl": None, "wdigest": None, "processes": [
        {"pid": 2288, "ppid": 628, "name": "sqlservr.exe", "path": "C:\\Program Files\\Microsoft SQL Server\\MSSQL16.MSSQLSERVER\\MSSQL\\Binn\\sqlservr.exe", "user": "NT SERVICE\\MSSQLSERVER", "created": "2026-05-01T22:01:10Z", "loaded": 148, "new": True},
        {"pid": 5210, "name": "svchost.exe", "path": FAKE, "created": "2026-05-02T09:31:00Z", "loaded": 41},
        {"pid": 5400, "name": "powershell.exe", "path": POWERSHELL, "created": "2026-05-02T09:49:58Z", "loaded": 94, "net": True, "changed": [change("amsi.dll", "AmsiScanBuffer", 0x3860), change("ntdll.dll", "EtwEventWrite", 0x4F1A0, 4)],
         "regions": [region("0x7ff9b2200000", 327680, "other", RX)]},
        # a real Windows program that was started and then filled with another one
        {"pid": 5528, "ppid": 5210, "name": "dllhost.exe", "path": W + "dllhost.exe", "user": "DB-02\\svc_backup", "created": "2026-05-02T09:34:12Z", "loaded": 38, "new": True, "thread": 5532,
         "hollow": "0x140000000", "regions": [region("0x140000000", 389120, "program file")]}]},
    "DC-01": {"dir": "dc-01", "lsass": 640, "holders": [("svchost.exe", 6120, FAKE, "0x1410")], "ppl": None, "wdigest": None,
              "dump": {"path": "C:\\Windows\\Temp\\msi4f1c.tmp", "size": 178257920, "written": "2026-05-02T09:55:31Z", "modules": 96}, "processes": [
        {"pid": 1904, "ppid": 628, "name": "dns.exe", "path": W + "dns.exe", "user": "NT AUTHORITY\\SYSTEM", "created": "2026-05-01T22:00:40Z", "loaded": 58, "new": True},
        {"pid": 6120, "name": "svchost.exe", "path": FAKE, "created": "2026-05-02T09:51:00Z", "loaded": 41, "thread": 6188, "regions": [region("0x2a0000", 262144, "program file, first mark erased")]}]},
}
WINDOWS = [("csrss.exe", 540, 520), ("services.exe", 628, 532), ("lsass.exe", None, 532)]


def sample(tool):
    """The tool's own generator of the sample case, for its host clocks."""
    sys.path[:0] = [str(tool / "examples"), str(tool)]
    spec = importlib.util.spec_from_file_location("make_sample_case", tool / "examples/make_sample_case.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def second(hms):
    return f"2026-05-02T{hms}Z"


def live(host, h, at):
    def one(p):
        rs = [{"base": r["base"], "size": r["size"], "type": "private", "protect": r["protect"], "allocated_as": RWX} for r in p.get("regions", [])]
        odd = [{"tid": p["thread"], "start": hex(int(rs[0]["base"], 16) + 0x40), "region": rs[0]["base"], "size": rs[0]["size"], "type": "private", "protect": rs[0]["protect"], "executable": True}] if p.get("thread") else []
        return {"pid": p["pid"], "name": p["name"], "path": p["path"], "created": at(host, p["created"]), "complete": True, "module_count": p["loaded"], "modules_unnamed": 0, "exec_regions": len(rs),
                "exec_bytes": sum(r["size"] for r in rs), "exec_writable": sum("write" in r["protect"] for r in rs), "regions": rs, "threads_listed": 9, "threads_read": 9, "threads_refused": 0,
                "threads_not_reached": 0, "threads_unmapped": 0, "odd_threads": odd}
    ps, pids = h["processes"], [p["pid"] for p in h["processes"]]
    mods = [{"path": W + "ntdll.dll", "on_disk": True, "pids": pids}, *({"path": p["path"], "on_disk": True, "pids": [p["pid"]]} for p in ps if p["path"] == FAKE)]
    if net := [p["pid"] for p in ps if p.get("net")]:
        mods.append({"path": "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\clr.dll", "on_disk": True, "pids": net})
    holders = [("csrss.exe", 540, W + "csrss.exe", "0x1fffff"), *h["holders"]]
    return {"asked_seconds": 120, "seconds": 7.1, "complete": True, "read_at": at(host, second("14:04:38")), "processes_listed": len(ps) + 2, "processes_read": len(ps),
            "not_read": [{"pid": h["lsass"], "name": "lsass.exe", "path": W + "lsass.exe", "state": "skipped", "detail": "LSASS: its memory map and threads are never read"},
                         {"pid": 540, "name": "csrss.exe", "path": W + "csrss.exe", "state": "denied", "detail": "Access is denied (error 5)"}],
            "processes": [one(p) for p in ps], "modules": mods, "debug_privilege": True,
            "lsass": {"pid": h["lsass"], "state": "read", "detail": "51877 open handles on the host", "holders": [{"pid": pid, "count": 1, "access": [a], "name": n, "path": path} for n, pid, path, a in holders]}}


def read(host, h, at, no_lsass):
    def one(p):
        rs = [{"base": r["base"], "size": r["size"], "type": "private", "protect": r["protect"], "starts_like": r["like"], "header_at": "", "read": min(r["size"], MIB), "sha256": sha(f"afa-demo-{host}-{r['base']}")} for r in p.get("regions", [])]
        starts = [{"tid": p["thread"], "start": hex(int(rs[0]["base"], 16) + 0x40), "state": "read", "looks": "code", "reads_process_block": True, "jumps_to": "", "jumps_to_file": ""}] if p.get("thread") else []
        main = {"state": "not a program file", "address": p["hollow"], "holds": "memory that belongs to no file", "starts_like": "program file"} if p.get("hollow") else {"state": "its own file", "address": "0x7ff6a0000000", "holds": p["path"], "starts_like": ""}
        return {"pid": p["pid"], "name": p["name"], "path": p["path"], "created": at(host, p["created"]), "complete": True, "main": main, "error": "", "regions_unread": 0, "starts_total": len(starts), "files_unnamed": 0,
                "regions_total": len(rs), "regions_looked_at": len(rs), "regions": rs, "thread_starts": starts, "files_loaded": p["loaded"], "files_compared": p["loaded"], "files_late": 0, "files_in_part": 0,
                "changed": p.get("changed", []), "reads_refused": 0, "threads_unread": 0}
    ps = [one(p) for p in h["processes"]]
    left = [{"pid": 540, "name": "csrss.exe", "path": W + "csrss.exe", "state": "denied", "detail": "not read by the live memory tier either: Access is denied (error 5)"}]
    if no_lsass:
        left.append({"pid": h["lsass"], "name": "lsass.exe", "path": W + "lsass.exe", "state": "skipped", "detail": "LSASS: left out on request (-NoLsassRead)"})
    else:
        files = [{"path": W + f, "signature": "Valid", "signer": "CN=Microsoft Windows", "microsoft": True} for f in ("kerberos.dll", "lsass.exe", "lsasrv.dll", "ntdll.dll")]
        ps.append({**one({"pid": h["lsass"], "name": "lsass.exe", "path": W + "lsass.exe", "created": "2026-05-01T22:00:06Z", "loaded": len(files)}), "code_only": True, "reads_withheld": 0, "listed_whole": True, "left_out": [], "loaded_files": files})
    return {"asked_seconds": 300, "seconds": 12.6, "complete": True, "read_at": at(host, second("14:04:46")), "processes_listed": len(h["processes"]) + 2, "processes_read": len(ps), "not_read": left, "processes": ps, "files_not_compared": [],
            "totals": {"reads": 418, "reads_refused": 0, "reads_left_alone": 0, "bytes_read": 2621440, "code_pages_asked": 19200, "code_pages_compared": 11, "pages_not_resident": 0, "files_on_disk": 241}}


def guard(h):
    key = "HKLM\\SYSTEM\\CurrentControlSet\\Control\\"
    signed = [{"path": W + "csrss.exe", "on_disk": True, "signature": "Valid", "signer": "CN=Microsoft Windows Publisher, O=Microsoft Corporation, L=Redmond, S=Washington, C=US", "microsoft": True}]
    return {"settings": [{"key": key + "Lsa", "state": "read", "values": {"RunAsPPL": h["ppl"]} if h["ppl"] else {}},
                         {"key": key + "SecurityProviders\\WDigest", "state": "read", "values": {"UseLogonCredential": h["wdigest"]} if h["wdigest"] else {}}],
            "asr_rules": [], "security_services_running": [], "readers_left_out": 0,
            "readers": signed + [{"path": FAKE, "on_disk": True, "signature": "NotSigned", "signer": "", "microsoft": False} for _ in h["holders"]]}


def dumps(h, at, host):
    d = h.get("dump")
    found = [{"kind": "process dump", "written": at(host, d["written"]), "modules": d["modules"], "lsass": True, "first_module": W + "lsass.exe", "note": "", "path": d["path"], "size": d["size"],
              "created": at(host, d["written"]), "modified": at(host, d["written"]), "sha256": sha("afa-demo-dump").upper()}] if d else []
    return {"candidates": 214, "opened": 214, "not_reached": 0, "kept_elsewhere": 0, "kept_elsewhere_first": "", "failed": 0, "seconds": 3.9, "smallest": MIB, "places_refused": [], "last_access_setting": "",
            "found": found, "not_hashed": 0, "list_full": False}


def volatile(host, h, at, was):
    """What a reboot erases. The collector takes it first, on every run."""
    drivers = [{"base": hex(0xFFFFF80210000000 + n * 0x50000), "raw": f"\\SystemRoot\\System32\\drivers\\{f}", "path": f"C:\\Windows\\System32\\drivers\\{f}", "on_disk": True, "signature": "Valid",
                "signer": "CN=Microsoft Windows, O=Microsoft Corporation", "microsoft": True} for n, f in enumerate(("disk.sys", "storahci.sys", "tcpip.sys"))]
    order = [("TCP connections", 1), ("UDP endpoints", 1), ("addresses of the local network", 2), ("named pipes", 2), ("lists of processes and threads, compared", 6), ("loaded drivers", 6)]
    n = len(h["processes"]) + 3
    base = dict(was) if was else {"udp": [{"local": "0.0.0.0:123", "pid": 1188, "process": "svchost.exe"}], "neighbors": [], "pipes": ["lsass", "ntsvcs", "spoolss"], "smb_sessions": [], "smb_open_files": [], "logon_sessions": [], "program_files": []}
    return {**base, "read_order": [{"what": w, "at": at(host, second(f"14:04:{s:02d}"))} for w, s in order], "program_files_checked": n, "program_files_skipped": 0, "drivers": drivers,
            "lists": {"processes_listed": n, "threads_listed": 84, "asked_up_to": 12288, "highest_listed": 6188, "control_asked": 60, "control_answered": 60, "refused_threads": 0, "threads_not_listed_for": 0, "threads_found": 0,
                      "wmi_compared": True, "complete": True, "seconds": 2.4, "processes": [], "threads": [], "not_in_wmi": []}}


# ---- the change journal of the drive, as Windows' own query gives it (USN_RECORD_V2) ----
def usn(name, reason, ref, parent, at, number=0, folder=False):
    text = name.encode("utf-16-le")
    size = (60 + len(text) + 7) & ~7
    when = int((at - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds() * 10_000_000)
    return struct.pack("<IHHQQqqIIIIHH", size, 2, 0, 1 << 48 | ref, 1 << 48 | parent, number, when, reason, 0, 0, 0x10 if folder else 0x20, len(text), 60) + text.ljust(size - 60, b"\0")


def journal(host, h, at):
    """(records, folders) of drive C: what was made and deleted. Deleted programs stay visible here after the files are gone."""
    utc = lambda t: datetime.strptime(at(host, t), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    start = utc("2026-05-01T22:00:00Z")
    tree = {"Users": (40, 5), "Public": (41, 40), "Windows": (42, 5), "Temp": (43, 42), "ProgramData": (44, 5), "sync": (45, 44)}
    folders = usn(".", 0, 5, 5, start, folder=True) + b"".join(usn(n, 0, r, p, start, folder=True) for n, (r, p) in tree.items())
    made, gone, close = 0x100, 0x200, 0x80000000
    rows = {"WEB-01": [("2026-05-01T23:10:00Z", "MpCmdRun.log", 43, made), ("2026-05-02T09:12:20Z", "svchost.exe", 41, made), ("2026-05-02T09:13:00Z", "f.exe", 43, made), ("2026-05-02T09:41:10Z", "stage2.exe", 41, gone | close)],
            "DB-02": [("2026-05-01T23:10:00Z", "MpCmdRun.log", 43, made), ("2026-05-02T09:30:55Z", "svchost.exe", 41, made), ("2026-05-02T09:49:40Z", "deploy.ps1", 41, made), ("2026-05-02T09:58:20Z", "svcsync.exe", 45, made),
                      ("2026-05-02T10:26:02Z", "deploy.ps1", 41, gone | close), ("2026-05-02T10:26:04Z", "locker.exe", 41, gone | close)],
            "DC-01": [("2026-05-01T23:10:00Z", "MpCmdRun.log", 43, made), ("2026-05-02T09:50:50Z", "svchost.exe", 41, made), ("2026-05-02T09:55:20Z", "pd64.exe", 41, made), ("2026-05-02T09:55:31Z", "msi4f1c.tmp", 43, made),
                      ("2026-05-02T09:56:40Z", "pd64.exe", 41, gone | close)]}[host]
    return b"".join(usn(n, why, 900 + i, parent, utc(t), 4096 + i * 96) for i, (t, n, parent, why) in enumerate(rows)), folders


def write(tool, S, host, check, out):
    h, at = HOSTS[host], S.at
    live_s, read_s, no_lsass = CHECKS[check]
    pkg = out / f"{host}-{check}"
    shutil.copytree(tool / "examples/sample-case" / h["dir"], pkg)
    load = lambda n: json.loads((pkg / n).read_text(encoding="utf-8")) if (pkg / n).exists() else None
    m, new = load("manifest.json"), {}

    procs = load("processes.json")
    first = {p["pid"]: p for p in procs}
    for p in h["processes"]:
        if p["pid"] not in first:
            if not p.get("new"): sys.exit(f"{host}: {p['name']} ({p['pid']}) is not in the sample case any more. Update make_runs.py.")
            procs.append({"pid": p["pid"], "ppid": p["ppid"], "name": p["name"], "path": p["path"], "cmdline": p["path"], "user": p["user"], "created": at(host, p["created"]), "hash": ""})
    for name, pid, parent in WINDOWS:
        procs.append({"pid": pid or h["lsass"], "ppid": parent, "name": name, "path": W + name, "cmdline": "", "user": "NT AUTHORITY\\SYSTEM", "created": at(host, "2026-05-01T22:00:06Z"), "hash": ""})
    new["processes.json"] = sorted(procs, key=lambda p: p["pid"])

    new["live_memory.json"] = lm = live(host, h, at)
    pm = read(host, h, at, no_lsass) if read_s else None
    if pm: new["process_memory.json"] = pm
    new["volatile.json"] = volatile(host, h, at, load("volatile.json"))
    new["file_scan.json"] = {**load("file_scan.json"), "dumps": dumps(h, at, host)}
    new["journal.json"] = [{"drive": "C:", "state": "read", "detail": "", "file": "UsnJrnl_C.bin", "folders_file": "Folders_C.bin"}]
    cov = load("coverage.json")
    cov["lsass_guard"] = guard(h)
    cov["audit_policy"] = [a for a in cov["audit_policy"] if a["guid"] != KERNEL_OBJECT] + [{"subcategory": "Kernel Object", "guid": KERNEL_OBJECT, "setting": "No Auditing", "value": "0"}]
    own = {"live memory", "LSASS handles", "process memory", "process lists compared", "loaded drivers", "named pipes", "memory dump files", "change journal"}
    refused = "refused: csrss.exe (540)"
    src = [s for s in cov["sources"] if s["source"] not in own] + [
        S._src("process lists compared", "the system, WMI, and every number asked for", "read", len(procs)), S._src("loaded drivers", "EnumDeviceDrivers", "read", 3), S._src("named pipes", "\\\\.\\pipe\\", "read", 3),
        S._src("live memory", "running processes", "partial", lm["processes_read"], f"{lm['processes_read']} of {lm['processes_listed']} processes, {lm['seconds']} s; no process's memory was read, only what is mapped in it; {refused}"),
        S._src("LSASS handles", "system handle table", "read", len(lm["lsass"]["holders"]), lm["lsass"]["detail"]),
        S._src("process memory", "running processes", "partial", pm["processes_read"], f"process memory was READ, never changed: {pm['processes_read']} processes, 2.5 MiB in {pm['totals']['reads']} reads, {pm['seconds']} s; "
               + ("LSASS was not read" if no_lsass else "in LSASS code and file headers only, never its data") + f"; {refused}") if pm else S._src("process memory", "running processes", "skipped", 0, "off by default; -ProcessMemorySeconds turns it on"),
        S._src("change journal", "C:", "read", 1, "", "volume query"),
        S._src("memory dump files", "files of 1 MiB or more, and by name", "read", len(new["file_scan.json"]["dumps"]["found"]), "214 of 214 files opened for their first bytes, 3.9 s")]
    cov["sources"] = m["sources"] = src
    new["coverage.json"] = cov

    for name in ("live_memory.json", "process_memory.json"):          # the first collection's, when this run did not ask for it
        if name not in new:
            (pkg / name).unlink(missing_ok=True)
            m["files"] = [f for f in m["files"] if f["name"] != name]
    records, folders = journal(host, h, at)
    raw = {"raw/UsnJrnl_C.bin": records, "raw/Folders_C.bin": folders}
    for name, data in [*((n, json.dumps(d, indent=2).encode()) for n, d in new.items()), *raw.items()]:
        (pkg / "raw").mkdir(exist_ok=True)
        (pkg / name).write_bytes(data)
        digest = hashlib.sha256(data).hexdigest().upper()
        row = {"name": name, "sha256": digest, "count": len(new[name]) if isinstance(new.get(name), list) else 0 if name in raw else 1, **({"raw": True} if name in raw else {})}
        m["files"] = [f for f in m["files"] if f["name"] != name] + [row]
        if name in raw:
            m["raw_files"].append({"name": name, "sha256": digest, "source_sha256": digest, "size": len(data), "match": True, "error": "", "exported_at": second("14:05:10"), "note": "synthetic (make_runs.py)",
                                   "source": "change journal", "method": "volume query", "path": "C:"})
    m["collector_version"] = S_VERSION(tool)
    m["collected_at"], m["host"]["collected_at"], m["clock"]["measured_at"] = NOW, at(host, NOW), NOW
    m["collection"] = {**m["collection"], "target": f"{host}.corp.example", "started_at": second("14:04:00"), "finished_at": second("14:06:58"),
                       "parameters": {**m["collection"]["parameters"], "live_memory_seconds": live_s, "process_memory_seconds": read_s, "no_lsass_read": no_lsass}}
    m["raw_logs_staging"]["note"] = "synthetic (make_runs.py of the public demo): no raw .evtx files; records are cited by their number in each host's own log"
    (pkg / "manifest.json").write_text(json.dumps(m, indent=2), encoding="utf-8")
    return pkg


def S_VERSION(tool):
    import re
    return re.search(r"\$CollectorVersion\s*=\s*'([\d.]+)'", (tool / "collector/Invoke-AfaCollect.ps1").read_text(encoding="utf-8-sig")).group(1)


def packages(tool, out):
    S = sample(Path(tool))
    return {(host, check): write(Path(tool), S, host, check, Path(out)) for host in HOSTS for check in CHECKS}


if __name__ == "__main__":
    for (host, check), p in packages(Path(sys.argv[1]).resolve(), Path(sys.argv[2])).items():
        print(host, check, p)
