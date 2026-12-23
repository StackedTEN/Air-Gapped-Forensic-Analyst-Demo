"""Write samples/: made-up VPN, Linux, vCenter and engagement records that go beside the tool's own sample case
(IR-2026-045), so the demo shows the screens that read them. The line forms are those the tool's tests use; names are
invented and addresses are documentation space. They agree with the case: the intrusion begins with a download on WEB-01,
not at the VPN, and the server that is used against the virtual machines is DB-02, after it was taken over.
"""
import csv, io, json, shutil, sys, tarfile
from pathlib import Path

OUT = Path(__file__).resolve().parent / "samples"
D, DB02, WEB01 = "2026-05-02T", "192.0.2.12", "192.0.2.11"

def vpn():
    def asa(ts, msg, pri=6): return f"<166>{ts} fw-01 : %ASA-{pri}-{msg}"
    def session(user, ip, inside, a, b, took):
        return [(a, asa(a, f"113039: Group <GP_ALL> User <{user}> IP <{ip}> AnyConnect parent session started.")),
                (a, asa(a[:-2] + "2Z", f"722051: Group <GP_ALL> User <{user}> IP <{ip}> IPv4 Address <{inside}> IPv6 address <::> assigned to session")),
                (b, asa(b, f"113019: Group = GP_ALL, Username = {user}, IP = {ip}, Session disconnected. Session Type: SSL, Duration: {took}, Bytes xmt: 18874368, Bytes rcv: 4194304, Reason: User Requested", 4))]
    rows = session("asmith", "198.51.100.23", "192.0.2.201", D + "07:42:00Z", D + "11:58:00Z", "4h:16m:00s")
    rows += session("bchen", "198.51.100.64", "192.0.2.202", D + "08:05:00Z", D + "09:20:00Z", "1h:15m:00s")
    return "\n".join(x for _, x in sorted(rows, key=lambda r: r[0])) + "\n"

def linux():
    def iso(t, msg, proc="sshd[812]"): return f"{D}{t}.123456+00:00 app-01 {proc}: {msg}"
    return {
        "var/log/auth.log": "\n".join([
            iso("07:55:10", "Accepted publickey for deploy from 192.0.2.50 port 50212 ssh2: ED25519 SHA256:cXAovSPs4B9KEWwi7AE7k51NI3E0FGUNxO/DwyySxus"),
            iso("09:56:02", f"Failed password for root from {DB02} port 58310 ssh2"),
            iso("09:56:09", f"Failed password for root from {DB02} port 58310 ssh2"),
            iso("09:56:31", f"Accepted password for deploy from {DB02} port 58322 ssh2"),
            iso("09:57:04", "  deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/bash", "sudo[2214]")]) + "\n",
        "home/deploy/.bash_history": "\n".join(["#1777708560", "systemctl status nginx", "#1777715840", "cat /etc/shadow", "#1777715895",
            "tar czf /tmp/site.tgz /srv/app/config", "#1777715960", "history -c"]) + "\n",
        "etc/crontab": "17 * * * * root cd / && run-parts --report /etc/cron.hourly\n",
        "etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndeploy:x:1000:1000::/home/deploy:/bin/bash\n",
        "etc/timezone": "Etc/UTC\n"}

def vcenter():
    def sso(ts, user, ip, kind, code):
        said = "logged in" if kind == "LoginSuccess" else "failed to log in"
        return f"{ts} " + json.dumps({"user": user, "client": ip, "timestamp": "", "description": f"User {user} {said} with response code {code}", "eventSeverity": "INFO", "type": f"com.vmware.sso.{kind}"})
    adm = "administrator@vsphere.local"
    log = "\n".join([sso(D + "07:20:11.204Z", adm, "192.0.2.50", "LoginSuccess", 200), sso(D + "10:08:02.310Z", adm, DB02, "LoginFailure", 401),
                     sso(D + "10:08:40.123Z", adm, DB02, "LoginSuccess", 200)]) + "\n"
    cols = ["Time", "Type", "UserName", "IpAddress", "UserAgent", "Vm", "Host", "Key", "FullFormattedMessage"]
    rows = [{"Time": D + "10:08:41.0000000Z", "Type": "UserLoginSessionEvent", "IpAddress": DB02, "UserAgent": "VMware-client/8.0.2", "FullFormattedMessage": f"User VSPHERE.LOCAL\\Administrator@{DB02} logged in as VMware-client/8.0.2"},
            {"Time": D + "10:09:20.0000000Z", "Type": "esx.audit.ssh.enabled", "Host": "esx-02", "FullFormattedMessage": "SSH access has been enabled."}]
    rows += [{"Time": f"{D}10:{10 + i // 3}:{(i % 3) * 20:02}.0000000Z", "Type": "VmPoweredOffEvent", "Vm": f"app-vm-{i + 1:02}", "Host": "esx-02", "FullFormattedMessage": f"app-vm-{i + 1:02} on esx-02 in DC is powered off"} for i in range(8)]
    out = io.StringIO()
    w = csv.DictWriter(out, cols, quoting=csv.QUOTE_ALL, lineterminator="\n")
    w.writeheader()
    w.writerows({**dict.fromkeys(cols, ""), "UserName": "VSPHERE.LOCAL\\Administrator", "Key": 4100 + n, **r} for n, r in enumerate(rows))
    return log, out.getvalue()

def main():
    shutil.rmtree(OUT, ignore_errors=True)
    (OUT / "vcenter/vc-01").mkdir(parents=True); (OUT / "vpn").mkdir(); (OUT / "linux").mkdir()
    (OUT / "vpn/fw-01.log").write_text(vpn(), encoding="utf-8")
    with tarfile.open(OUT / "linux/uac-app-01-linux-20260502120000.tar", "w") as t:
        for n, text in linux().items():
            i = tarfile.TarInfo("[root]/" + n); i.size = len(text.encode()); i.mtime = 1777723200
            t.addfile(i, io.BytesIO(text.encode()))
    log, events = vcenter()
    (OUT / "vcenter/vc-01/audit_events.log").write_text(log, encoding="utf-8")
    (OUT / "vcenter/vc-01/events.csv").write_text(events, encoding="utf-8")

if __name__ == "__main__":
    main()
