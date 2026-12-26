#!/usr/bin/env python3
"""Record an investigation, a hunt and two collections for the demo's pages "Investigate", "Hunt the enterprise", "Collect machines" and "Linux, Macs and VMware".

    python make_investigation.py /path/to/Air-Gapped-Forensic-Analyst

The tool's own loop (Invoke-AfaSweep.ps1) runs here against a stand-in for the network: the stand-in answers from the
tool's made-up sample cases instead of collecting from machines. What the page would show at each step is written into
recorded/*.json. The demo plays these steps, so the lists, the reasons and the numbers are the loop's own.

It needs PowerShell 7 (pwsh). build_demo.py only reads recorded/, so this is run again only when the loop or its page changed.
"""
import io, json, os, re, shutil, subprocess, sys, tarfile, tempfile, threading, time
from pathlib import Path

HERE, ROOT = Path(__file__).resolve().parent, Path(sys.argv[1]).resolve()
os.chdir(ROOT)
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
from test_sweep import FAKE
from afa.investigating import Investigations, asked

PWSH = shutil.which("pwsh") or sys.exit("PowerShell 7 (pwsh) is needed.")
SLOW = "Start-Sleep -Milliseconds 1500\n"
fake = FAKE.replace("$c -like 'off-*'", "$c -in 'fs-03', 'app-09'").replace("reason = 'no answer'", "reason = 'WinRM cannot complete the operation: the machine does not answer'")
i = fake.index("Add-Content -Path")
assert fake.count("$c -in 'fs-03'") == 1
fake = fake[:i] + SLOW + fake[i:]


def over_ssh(path, up):
    """The window of a run over SSH, without a window: the tool's own serverruns.py, with a stand-in for the connection. It answers with the demo's
    made-up Linux server and Mac, the tool's made-up ESXi logs and a stand-in for vCenter, and one server does not answer."""
    from afa import serverruns
    AT = {"app-01": ["192.0.2.21"], "app-02": ["192.0.2.22"], "mac-01": ["192.0.2.50"], "esx-01": ["192.0.2.31"], "vc-01": ["192.0.2.30"]}

    def collect(target, out, *a, system="linux", **k):
        time.sleep(1.5)
        if target.endswith("app-02"):
            raise serverruns.Refused("nothing was collected: the connection ended before the script began")
        if system == "linux":
            shutil.copy(HERE / "samples/linux/app-01.afa", out)
        elif system == "macos":
            shutil.copy(HERE / "samples/macs/mac-01.afa", out)
        else:
            logs = io.BytesIO()
            with tarfile.open(fileobj=logs, mode="w") as t:
                for f in sorted((ROOT / "examples/sample-esxi/esx-01").glob("*.log")):
                    t.add(f, "scratch/log/" + f.name)
            Path(out).write_bytes(b"AFA-ESXI 1 1.0.0\nS text live:hostname\n|   Host Name: esx-01\nE read \nZ 1\nT\n" + logs.getvalue() + b"\nAFA-END 0\n")
        return {"file": str(out), "sha256": "", "trouble": []}

    def ask_vcenter(target, out, *a, **k):            # only whether it came is shown on the page
        time.sleep(1.5)
        Path(out).parent.mkdir(parents=True, exist_ok=True)
        Path(out).write_text("{}", encoding="utf-8")
        return {"file": str(out), "sha256": "", "trouble": []}

    class Window:
        def __init__(self):
            fence = lambda job: serverruns.Fence(job["exclude"], addresses=lambda n: AT.get(n, []), names=lambda a: [])          # noqa: E731
            play = lambda job, folder, **k: serverruns.run(job, folder, collect=collect, fence=fence(job), real=lambda t, p: "", mine=lambda a: "192.0.2.99", ask_vcenter=ask_vcenter, **k)      # noqa: E731
            serverruns.overssh._aloud = lambda text: None
            self.t = threading.Thread(target=serverruns.main, args=(path,), kwargs={"run_": play}, daemon=True)
            self.t.start()

        def poll(self): return None if self.t.is_alive() else 0
    return Window()


# Investigate and Hunt start the tool's own part for servers (python -m afa.serverruns) in a process of its own. This stands in for its ssh and its name service there.
PATCH = """import json, os, sys
if "afa.serverruns" in " ".join(sys.orig_argv):
    import shutil, socket, time
    from pathlib import Path
    from afa import overssh
    have = json.loads(os.environ["DEMO_SERVERS"])

    def collect(target, out, *a, system="linux", **k):
        time.sleep(0.6)
        name = target.rpartition("@")[2]
        if name not in have:
            raise overssh.Refused("nothing was collected: the connection ended before the script began")
        shutil.copy(have[name][1], out)
        return {"file": str(out), "sha256": "", "trouble": []}
    overssh.collect, overssh._aloud = collect, lambda text: None

    def look(name, *a, **k):
        if name not in have:
            raise socket.gaierror("not known")
        return [(2, 1, 6, "", (have[name][0], 0))]
    def back(address):
        raise socket.herror("not known")
    socket.getaddrinfo, socket.gethostbyaddr = look, back
"""


def esxi_file(t):
    """The tool's made-up ESXi logs, in the form in which its own collector brings them."""
    logs = io.BytesIO()
    with tarfile.open(fileobj=logs, mode="w") as x:
        for f in sorted((ROOT / "examples/sample-esxi/esx-01").glob("*.log")):
            x.add(f, "scratch/log/" + f.name)
    out = t / "esx-01.afa"
    out.write_bytes(b"AFA-ESXI 1 1.0.0\nS text live:hostname\n|   Host Name: esx-01\nE read \nZ 1\nT\n" + logs.getvalue() + b"\nAFA-END 0\n")
    return out


def record(name, body, case, hits, words, there=None):
    with tempfile.TemporaryDirectory() as t:
        t = Path(t)
        (t / "stand-in.ps1").write_text(fake, encoding="utf-8")
        (t / "in").mkdir()
        (t / "in/sitecustomize.py").write_text(PATCH, encoding="utf-8")
        have = {h: (at, str(esxi_file(t) if f == "esxi" else f)) for h, (at, f) in (there or {}).items()}
        env = {**os.environ, "PYTHONPATH": os.pathsep.join((str(t / "in"), str(ROOT))), "DEMO_SERVERS": json.dumps(have), "FAKE_LOG": str(t / "log"), "FAKE_CASE": str(case), "FAKE_FLEET": str(ROOT / "examples/sample-fleet"), "FAKE_HITS": hits, "FAKE_STOP": "", "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT": "1"}
        inv = Investigations(t / "out", ready=lambda: "", start=over_ssh if name == "servers" else lambda job, up: subprocess.Popen([PWSH, "-NoProfile", "-NonInteractive", "-File", str(ROOT / "collector/Invoke-AfaInvestigateRun.ps1"), "-Job", str(job), "-Collector", str(t / "stand-in.ps1")],
                                                                                                cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        run, states, last = inv.start(asked({**body, "by": "Demo analyst", "ask_account": False}), "Demo analyst")["id"], [], ""
        while True:
            s = inv.state(run)
            key = json.dumps({k: v for k, v in s.items() if k not in ("seconds", "lines", "stopping")}, sort_keys=True)
            if key != last and not (states and s["state"] == "running" and s["now"]["step"] == states[-1]["now"]["step"] and s["now"]["step"] in ("finish",)):
                states.append(s)
                last = key
            if s["state"] in ("done", "failed"):
                break
            time.sleep(0.05)
        if s["state"] != "done":
            sys.exit(f"{name}: {s['detail']}")
        kept = Path(s["folder"]) / ("servers/run.json" if name == "servers" else "run/sweep-run.json")
        text = json.dumps({"states": states, "record": json.loads(kept.read_text(encoding="utf-8-sig"))}, separators=(",", ":"))
        text = text.replace(json.dumps(str(t / "out" / run))[1:-1], f"C:\\\\Cases\\\\collections\\\\{name}-demo").replace(run, f"{name}-demo")
        if hit := re.search(r"/(?:home|root|tmp)/[^\"]{0,60}", text):
            sys.exit(f"A path of this computer would be shown: {hit.group(0)}")
        (HERE / "recorded").mkdir(exist_ok=True)
        (HERE / "recorded" / f"{name}.json").write_text(text, encoding="utf-8")
        print(f"{name}: {len(states)} steps, {words(s)}, {s['stopped']}")


record("investigate", {"kind": "investigate", "first": "host", "host": "web-01", "scope": "web-01, db-02, dc-01, app-07, app-08, fs-03", "exclude": "plant-*", "case_id": "IR-2026-045",
                       "linux": "deploy@app-01", "macos": "deploy@mac-01", "esxi": "esx-01"}, ROOT / "examples/sample-case", "db-02",
       lambda s: f"{s['packages']} packages, {s['server_count']} servers", {"app-01": ("192.0.2.21", HERE / "samples/linux/app-01.afa"), "mac-01": ("192.0.2.50", HERE / "samples/macs/mac-01.afa"), "esx-01": ("192.0.2.31", "esxi")})
record("servers", {"kind": "servers", "linux": "deploy@app-01\napp-02", "linux_account": "deploy", "macos": "deploy@mac-01", "esxi": "esx-01", "vcenter": "reader@vsphere.local@vc-01", "onward": True, "server_scope": "app-*", "exclude": "plant-*, 192.0.2.240/28", "case_id": "IR-2026-045"}, "", "",
       lambda s: f"{s['server_count']} servers, {len(s['servers']['further'])} further")
kinds = {k: sorted((ROOT / "examples/sample-servers").glob(f"{k}-*.afa")) for k in ("app", "mac")}
fleet = sorted(p.name for p in (ROOT / "examples/sample-fleet").iterdir() if p.is_dir())
record("hunt", {"kind": "hunt", "scope": ", ".join([*fleet, "app-09"]), "exclude": "plant-*", "follow": True, "case_id": "HUNT-2026-007", "linux_account": "ops", "linux": "\n".join(f.stem for f in kinds["app"]), "macos": "\n".join(f.stem for f in kinds["mac"])},
       ROOT / "examples/sample-fleet", "", lambda s: f"{s['hunt']['leads']} leads, followed on {len(s['hunt']['followed'])}, {s['server_count']} servers", {f.stem: (f"10.0.4.{n}", f) for n, f in enumerate([*kinds["app"], *kinds["mac"]], 31)})
# one that does not answer, and one that is not in the scope
record("collect", {"kind": "collect", "first": "host", "host": "db-02\ndc-01\nfs-03\nlab-99", "scope": "db-02, dc-01, fs-03", "exclude": "plant-*.corp.example", "case_id": "IR-2026-045"}, ROOT / "examples/sample-case", "", lambda s: f"{s['packages']} packages")
