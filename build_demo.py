#!/usr/bin/env python3
"""Build the public demo from the real tool.

The demo is the tool's own console (afa/static/index.html) over the tool's own output
for the SYNTHETIC sample case. Nothing is redrawn by hand: this script opens the case with
the real engine, saves what each console request returns, and adds a small layer that
answers those requests from the saved files, because a static site has no engine behind it.

    pip install -r <tool>/requirements.txt httpx
    python build_demo.py /path/to/Air-Gapped-Forensic-Analyst
    python check_demo.py /path/to/Air-Gapped-Forensic-Analyst      # before publishing

Writes index.html and data/*.json and ask.js. No real evidence, no model, no network.
"""
import json, os, re, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else os.environ.get("AFA_REPO", HERE.parent / "Air-Gapped-Forensic-Analyst")).resolve()
if not (ROOT / "afa").is_dir():
    sys.exit(f"Tool repo not found at {ROOT}. Usage: python build_demo.py <path-to-Air-Gapped-Forensic-Analyst>")
os.chdir(ROOT)
sys.path[:0] = [str(ROOT), str(HERE)]
import make_runs
import make_samples

from fastapi.testclient import TestClient
from afa import esxi, linux, vcenter, vpn
from afa.gui import create_app

VERSION = re.search(r'__version__\s*=\s*"([^"]+)"|^version\s*=\s*"([^"]+)"',
                    (ROOT / "afa/__init__.py").read_text() + "\n" + (ROOT / "pyproject.toml").read_text(), re.M)
VERSION = next(g for g in VERSION.groups() if g)
COMMIT = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()

SAMPLES = HERE / "samples"
make_samples.main()
SOURCE = {"packages": "examples/sample-case", "velociraptor": Path("examples/sample-velociraptor"), "esxi": esxi.load([Path("examples/sample-esxi")]),
          "vpn": vpn.load([SAMPLES / "vpn"]), "linux": linux.load([SAMPLES / "linux"]), "vcenter": vcenter.load([SAMPLES / "vcenter/vc-01"])}

# An engagement folder beside the case, made with the tool's own commands, so the Findings page shows reviews.
def afa(*args):
    done = subprocess.run([sys.executable, "-m", "afa.cli", *map(str, args)], capture_output=True, text=True)
    if done.returncode: sys.exit(f"afa {' '.join(map(str, args[:3]))}: {done.stdout[-600:]}{done.stderr[-600:]}")
ENGAGE = Path(tempfile.mkdtemp()) / "engagement"
afa("engage", "start", ENGAGE, "--case", "IR-2026-045", "--customer", "Example Corp (synthetic)")
from afa import engagement
engagement.answer(ENGAGE, {"exclude": "none"})     # without an answer the tool gives no line to collect with
afa("engage", "use", ENGAGE, "--packages", "examples/sample-case", "--velociraptor", "examples/sample-velociraptor", "--esxi", "examples/sample-esxi",
    "--vpn", SAMPLES / "vpn", "--linux", SAMPLES / "linux", "--vcenter", SAMPLES / "vcenter/vc-01")
from afa.casebook import register_of
from afa.correlate import open_case
case = open_case("examples/sample-case", velociraptor=SOURCE["velociraptor"], vpn=SOURCE["vpn"], esxi=SOURCE["esxi"], linux=SOURCE["linux"], vcenter=SOURCE["vcenter"])
REVIEWS = [("WEB-01 -> DB-02 as svc_backup", "confirmed", ""), ("DB-02 -> DC-01 as svc_backup", "confirmed", ""),
           ("svc_backup asked for a ticket to fs-03", "open", "FS-03 has no package yet. Collect it before this is settled.")]
items = register_of(case, None)["items"]
for start, decision, reason in REVIEWS:
    hit = [i["id"] for i in items if i["statement"].startswith(start)]
    if len(hit) != 1: sys.exit(f"Expected one finding that starts {start!r}, found {len(hit)}.")
    afa("engage", "review", ENGAGE, hit[0], decision, "--by", "Demo reviewer", *(["--reason", reason] if reason else []))
SOURCE["engagement"] = ENGAGE
if "--serve" in sys.argv:          # the real tool with the same evidence, for check_demo.py to compare the pages with
    import uvicorn
    uvicorn.run(create_app(SOURCE), host="127.0.0.1", port=8899, log_level="warning")
    sys.exit()
api = TestClient(create_app(SOURCE))

def get(path):
    r = api.get("/api/" + path)
    r.raise_for_status()
    return r.json()

DATA = HERE / "data"
DATA.mkdir(exist_ok=True)
for old in DATA.glob("*.json"):
    old.unlink()
def save(name, obj):
    (DATA / f"{name}.json").write_text(json.dumps(obj, separators=(",", ":"), ensure_ascii=False), encoding="utf-8")

mode, campaign = get("mode"), get("campaign")
hosts = mode["hosts"]
for name in ("mode", "graph", "stack", "hunt", "targets", "findings"):
    save(name, get(name))
save("campaign", campaign)
views = {}
for h in hosts:
    views[h] = get("host/" + h)
    save("host-" + h, views[h])

# ---- the Collect memory button: made-up second collections, opened by the tool as if its button had brought them ----
from afa import collecting
if {k: (a, b, c) for k, (a, b, c) in collecting.CHECKS.items()} != make_runs.CHECKS: sys.exit("The button's checks changed in the tool. Update make_runs.py.")
if list(make_runs.HOSTS) != hosts and sorted(make_runs.HOSTS) != sorted(hosts): sys.exit("The sample case has other hosts now. Update make_runs.py.")
OUT = Path(tempfile.mkdtemp())
made = make_runs.packages(ROOT, OUT / "made")
runs = collecting.Runs(OUT, ready=lambda: "")
button = TestClient(create_app({**SOURCE, "runs": runs}), base_url="http://127.0.0.1", client=("127.0.0.1", 50000))
clocks, collector = {}, make_runs.S_VERSION(ROOT)
for (h, check), pkg in made.items():
    run = OUT / f"console-20260502-140400-{h.lower()}-{check}"
    run.mkdir()
    pkg.rename(run / "package")
    (run / "job.json").write_text(json.dumps({"host": h, "case_id": mode["case_id"], "started_at": make_runs.NOW}))
    (run / "state.json").write_text(json.dumps({"state": "done", "detail": "package"}))
    r = button.get(f"/api/collect/{run.name}/host/{h}")
    r.raise_for_status()
    page = r.json()
    if not page["custody"]["ok"]: sys.exit(f"{h} {check}: the made-up package does not verify.")
    page["run"]["folder"] = ""
    save(f"run-{h}-{check}", page)
    clock = json.loads((run / "package/manifest.json").read_text())["clock"]
    clocks[h] = [f"{clock['offset_seconds']:,.3f}", f"{clock['uncertainty_seconds']:.3f}"]

# ---- Ask: the tool's own rules and its own sentences (see ask_port.py) --------------------
import ask_port
from afa import providers as P, sysmon

facts = {h: {**{k: bool(getattr(e, k)) for k in ("journal", "sysmon", "process_memory", "live_memory", "shimcache", "amcache", "filesystem", "prefetch", "browser", "programs", "network", "processes")},
             "sysmon": sysmon.present(e), "memory": {"files": bool(e.memory.get("files"))}, "events": [{"event_id": i} for i in sorted({x.get("event_id") for x in e.events} - {None})]} for h, e in case.evidence.items()}
for h, e in case.evidence.items():
    if bool(e.sysmon) != sysmon.present(e): sys.exit("The page keeps one fact for Sysmon, and here it would need two.")
    if e.dhcp and e.dhcp.get("rows"): sys.exit("DHCP rows are in the case: ask_port.py does not carry them yet.")
about = {"evidence": {h: {"dhcp": {}, "process_memory": bool(e.process_memory)} for h, e in case.evidence.items()},
         "campaign": {"hosts": [{"accounts": sorted(x.get("accounts", []))} for x in campaign["hosts"]], **{k: bool(campaign.get(k)) for k in ("esxi", "vcenter", "linux")}}}
ask_js = ask_port.rules_js(P, facts, about, None) + ask_port.LOOKUP
answers, known = ask_port.bank(P, case)
def real(q, h):
    r = api.post("/api/ask", json={"question": q, **({"host": h} if h else {})}).json()
    return {"text": r["text"], "grounded": r["grounded"], "tool_calls": r["tool_calls"]}
asked, wrong = ask_port.check(ask_js, answers, real, ask_port.questions(P, known, hosts, sorted((ROOT / "tests").glob("test_*.py"))), hosts)
if wrong:
    for q, h, got, want in wrong[:12]: print("DIFFERENT", repr(q), h, "\n   page:", str(got)[:260], "\n   tool:", str(want)[:260])
    sys.exit(f"Ask: {len(wrong)} of {asked} answers differ from the tool. Nothing was written.")
save("ask", answers)
(HERE / "ask.js").write_text("/* Written by build_demo.py from the tool's afa/providers.py. Do not edit. */\nwindow.askEngine=(()=>{" + ask_js + "return askEngine;})();\n", encoding="utf-8")

# ---- the console itself, with the demo layer added ----------------------------------------
html = (ROOT / "afa/static/index.html").read_text(encoding="utf-8")
def put(old, new):
    global html
    if html.count(old) != 1:
        sys.exit(f"The console changed: expected exactly one {old!r}, found {html.count(old)}. Update build_demo.py.")
    html = html.replace(old, new)

layer = (HERE / "demo_layer.html").read_text(encoding="utf-8")
part = lambda name: re.search(rf"<!--{name}-->\n(.*?)\n<!--/{name}-->", layer, re.S).group(1).replace("{{VERSION}}", VERSION).replace("{{COMMIT}}", COMMIT).replace("{{COLLECTOR}}", json.dumps({"version": collector, "case_id": mode["case_id"], "domain": "corp.example", "clock": clocks}))
put("<title>Air-Gapped Forensic Analyst</title>", "<title>Air-Gapped Forensic Analyst</title>\n" + part("head"))
put("</style>\n</head>", part("style") + "\n</style>\n</head>")
put("</span> Runs locally, sends nothing out</div>", "</span> The real tool runs locally</div>")
put('  <div class="col">\n', '  <div class="col">\n' + part("banner") + "\n")
put("<script>\nconst $ =", part("script") + "\n<script>\nconst $ =")
put("</script>\n</body>", "</script>\n" + part("after") + "\n</body>")
(HERE / "index.html").write_text(html, encoding="utf-8")
total = sum(p.stat().st_size for p in DATA.glob("*.json"))
print(f"AFA {VERSION} ({COMMIT}): {len(hosts)} hosts, Ask identical to the tool on {asked:,} questions, data {total // 1024} KB, page {len(html) // 1024} KB")
