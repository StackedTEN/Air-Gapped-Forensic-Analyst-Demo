#!/usr/bin/env python3
"""Record an investigation, a hunt and a collection for the demo's pages "Investigate", "Hunt the enterprise" and "Collect machines".

    python make_investigation.py /path/to/Air-Gapped-Forensic-Analyst

The tool's own loop (Invoke-AfaSweep.ps1) runs here against a stand-in for the network: the stand-in answers from the
tool's made-up sample cases instead of collecting from machines. What the page would show at each step is written into
recorded/*.json. The demo plays these steps, so the lists, the reasons and the numbers are the loop's own.

It needs PowerShell 7 (pwsh). build_demo.py only reads recorded/, so this is run again only when the loop or its page changed.
"""
import json, os, re, shutil, subprocess, sys, tempfile, time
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


def record(name, body, case, hits, words):
    with tempfile.TemporaryDirectory() as t:
        t = Path(t)
        (t / "stand-in.ps1").write_text(fake, encoding="utf-8")
        env = {**os.environ, "FAKE_LOG": str(t / "log"), "FAKE_CASE": str(case), "FAKE_FLEET": str(ROOT / "examples/sample-fleet"), "FAKE_HITS": hits, "FAKE_STOP": "", "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT": "1"}
        inv = Investigations(t / "out", ready=lambda: "", start=lambda job, up: subprocess.Popen([PWSH, "-NoProfile", "-NonInteractive", "-File", str(ROOT / "collector/Invoke-AfaInvestigateRun.ps1"), "-Job", str(job), "-Collector", str(t / "stand-in.ps1")],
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
        text = json.dumps({"states": states, "record": json.loads((Path(s["folder"]) / "run/sweep-run.json").read_text(encoding="utf-8-sig"))}, separators=(",", ":"))
        text = text.replace(json.dumps(str(t / "out" / run))[1:-1], f"C:\\\\Cases\\\\collections\\\\{name}-demo").replace(run, f"{name}-demo")
        if hit := re.search(r"/(?:home|root|tmp)/[^\"]{0,60}", text):
            sys.exit(f"A path of this computer would be shown: {hit.group(0)}")
        (HERE / "recorded").mkdir(exist_ok=True)
        (HERE / "recorded" / f"{name}.json").write_text(text, encoding="utf-8")
        print(f"{name}: {len(states)} steps, {words(s)}, {s['stopped']}")


record("investigate", {"kind": "investigate", "first": "host", "host": "web-01", "scope": "web-01, db-02, dc-01, app-07, app-08, fs-03", "exclude": "plant-*.corp.example", "case_id": "IR-2026-045"}, ROOT / "examples/sample-case", "db-02",
       lambda s: f"{s['packages']} packages")
fleet = sorted(p.name for p in (ROOT / "examples/sample-fleet").iterdir() if p.is_dir())
record("hunt", {"kind": "hunt", "scope": ", ".join([*fleet, "app-09"]), "exclude": "plant-*.corp.example", "follow": True, "case_id": "HUNT-2026-007"}, ROOT / "examples/sample-fleet", "", lambda s: f"{s['hunt']['leads']} leads, followed on {len(s['hunt']['followed'])}")
# one that does not answer, and one that is not in the scope
record("collect", {"kind": "collect", "first": "host", "host": "db-02\ndc-01\nfs-03\nlab-99", "scope": "db-02, dc-01, fs-03", "exclude": "plant-*.corp.example", "case_id": "IR-2026-045"}, ROOT / "examples/sample-case", "", lambda s: f"{s['packages']} packages")
