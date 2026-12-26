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
import json, os, re, subprocess, sys, tempfile, time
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
from afa.gui import create_app

VERSION = re.search(r'__version__\s*=\s*"([^"]+)"|^version\s*=\s*"([^"]+)"',
                    (ROOT / "afa/__init__.py").read_text() + "\n" + (ROOT / "pyproject.toml").read_text(), re.M)
VERSION = next(g for g in VERSION.groups() if g)
COMMIT = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()

SAMPLES = HERE / "samples"
make_samples.main()

# ---- everything lies in one neutral folder, and the made-up engagement has the case's own clock -------------
import shutil
from datetime import date, datetime, timedelta, timezone
from afa import adding, casereport, engagement as eng, register, report

BASE = Path(tempfile.gettempdir()) / "afa-demo"      # shown as C:\\Cases
shutil.rmtree(BASE, ignore_errors=True)
EVIDENCE, ENGAGE = BASE / "evidence", BASE / "IR-2026-045"
for src, name in (("examples/sample-case", "packages"), ("examples/sample-velociraptor", "velociraptor"), ("examples/sample-esxi", "esxi"), (SAMPLES / "vpn", "vpn"), (SAMPLES / "linux", "linux"), (SAMPLES / "macs", "macs"), (SAMPLES / "vcenter", "vcenter"), (SAMPLES / "checks", "checks")):
    shutil.copytree(src, EVIDENCE / name)
WHO = "Demo analyst"


class Clock(datetime):
    """The time in the made-up case. Each look at it moves it on by a few seconds."""
    at = datetime(2026, 5, 2, 10, 26, tzinfo=timezone.utc)

    @classmethod
    def now(cls, tz=None):
        cls.at += timedelta(seconds=7)
        return cls.at if tz else cls.at.replace(tzinfo=None)


class Day(date):
    @classmethod
    def today(cls): return Clock.at.date()


for m in (eng, register, casereport, report): m.datetime = Clock
eng.date = Day
def clock(hour, minute): Clock.at = datetime(2026, 5, 2, hour, minute, tzinfo=timezone.utc)

clock(10, 26)
eng.start(ENGAGE, "IR-2026-045", "Example Corp (made up)")
eng.answer(ENGAGE, {"exclude": "plant-*.corp.example", "safe_channel": "yes", "decider": "The head of IT operations, by phone at any hour", "noticed": "Files on DB-02 got the ending .k7sample, and every folder has the same note",
                    "noticed_at": "2026-05-02", "time_zone": "UTC", "encrypting_now": "no", "affected": "DB-02", "domain_controllers": "DC-01", "domain": "corp.example", "winrm": "yes", "esxi": "yes", "esxi_restarted": "no", "vcenter": "yes",
                    "vpn": "Cisco ASA", "vpn_mfa": "yes", "linux": "yes", "macs": "yes", "storage": "none", "dhcp_dns": "yes", "edr": "Microsoft Defender", "siem": "Firewall and VPN logs, 30 days", "cloud": "no", "backups": "yes", "done_already": "Nothing yet"}, WHO)
SPEC = {"packages": str(EVIDENCE / "packages"), "velociraptor": str(EVIDENCE / "velociraptor"), "esxi": [str(EVIDENCE / "esxi")], "vpn": [str(EVIDENCE / "vpn")], "linux": [str(EVIDENCE / "linux"), str(EVIDENCE / "macs")], "vcenter": [str(EVIDENCE / "vcenter")], "checks": [str(EVIDENCE / "checks")]}
adding.write_sources(ENGAGE, SPEC)
from afa.opening import open_path
# what the investigation and the hunt of this demo wrote about themselves (make_investigation.py)
from afa.investigating import Investigations
PLAYED = {k: json.loads((HERE / "recorded" / f"{k}.json").read_text(encoding="utf-8")) for k in ("investigate", "hunt", "collect", "servers")}
class Recorded(Investigations):
    def record_for(self, packages): return PLAYED["investigate"]["record"]
console = TestClient(create_app({"out": BASE / "collections", "collect": True, "investigations": Recorded(BASE / "collections")}), base_url="http://127.0.0.1", client=("127.0.0.1", 50000))
TOKEN = console.get("/api/console").json()["token"]
def press(where, /, **body):
    """One press on the tool's own page, followed to its end."""
    r = console.post("/api/" + where, json=body, headers={"X-AFA-Token": TOKEN}).json()
    while str(r.get("id", "")).startswith("work-") and r["state"] == "running":
        time.sleep(0.05)
        r = console.get("/api/work/" + r["id"]).json()
    if r.get("detail") and "error" not in r and r.get("state") != "done": sys.exit(f"{where} {str(body)[:120]}: {r['detail']}")
    return r.get("result", r)
press("open", path=str(ENGAGE))
press("person", name=WHO)
clock(10, 34)
PLAN = press("results", id="plan")
asked = {r["key"]: r["id"] for r in eng.requests(ENGAGE)["items"]}
clock(10, 48)
for key, to, due in (("rules", "The head of IT operations", "2026-05-02"), ("esxi", "The virtualization team", "2026-05-02"), ("memory", "The virtualization team", "2026-05-02"), ("vpn", "The network team", "2026-05-02"),
                     ("windows", "The head of IT operations", "2026-05-02"), ("names", "The network team", "2026-05-04"), ("vcenter", "The virtualization team", "2026-05-02"), ("linux", "The web team", "2026-05-03"), ("macs", "The operations team", "2026-05-03"), ("central", "The security team", "2026-05-02")):
    if key not in asked: sys.exit(f"The first plan has no request {key!r} any more. Update build_demo.py.")
    eng.set_request(ENGAGE, asked[key], "asked", WHO, to, due)
clock(12, 20)
for key, kind, who in (("esxi", "esxi", "The virtualization team"), ("vcenter", "vcenter", "The virtualization team"), ("linux", "linux", "The web team"), ("macs", "macs", "The operations team"), ("vpn", "vpn", "The network team")):
    eng.receive(ENGAGE, asked[key], [EVIDENCE / kind], who, "The customer's file share", WHO)
eng.set_request(ENGAGE, asked["memory"], "unavailable", WHO, note="Their storage has no room for a snapshot with memory.")
eng.set_request(ENGAGE, asked["windows"], "withdrawn", WHO, note="The account came by phone, and the three servers are collected.")
clock(12, 52)
adding.record(ENGAGE, SPEC, WHO, lambda text="": None)
press("open", path=str(ENGAGE))
if (left := console.get("/api/evidence").json())["unrecorded"]: sys.exit(f"Not in the register: {left['unrecorded']}")
clock(15, 10)
REVIEWS = [("WEB-01 -> DB-02 as svc_backup", "confirmed", ""), ("DB-02 -> DC-01 as svc_backup", "confirmed", ""),
           ("svc_backup asked for a ticket to fs-03", "open", "FS-03 has no package yet. Collect it before this is settled.")]
items = console.get("/api/findings").json()["register"]["items"]
for start, decision, reason in REVIEWS:
    hit = [i for i in items if i["statement"].startswith(start)]
    if len(hit) != 1: sys.exit(f"Expected one finding that starts {start!r}, found {len(hit)}.")
    press("review", finding=hit[0]["id"], digest=hit[0]["digest"], decision=decision, reason=reason)
if "--serve" in sys.argv:          # the real tool with the same evidence, for check_demo.py to compare the pages with
    import uvicorn
    app = create_app({"out": BASE / "collections", "collect": True, "investigations": Recorded(BASE / "collections")})
    with TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 50000)) as c:
        head = {"X-AFA-Token": c.get("/api/console").json()["token"]}
        job = c.post("/api/open", json={"path": str(ENGAGE)}, headers=head).json()
        while c.get("/api/work/" + job["id"]).json()["state"] == "running": time.sleep(0.1)
        c.post("/api/person", json={"name": WHO}, headers=head)
    uvicorn.run(app, host="127.0.0.1", port=8899, log_level="warning")
    sys.exit()

def seen(text, sep="\\\\"):
    """No path of the computer that built this. The made-up case lies under C:\\Cases, and the tool in C:\\AFA. `sep`: a backslash as it is written in JSON, or a plain one."""
    for here, there in ((BASE, "Cases"), (ROOT, "AFA")):
        text = re.sub(re.escape(str(here)) + r"((?:/[\w.\-\[\]]+)*)", lambda m: f"C:{sep}{there}" + m.group(1).replace("/", sep), text)
    if hit := re.search(r"/(?:home|root|tmp)/[^\"]{0,60}", re.sub(r"(?:/var/tmp|/home/(?:deploy|ann|ben)|/root/\.(?:ssh|bash_history))\b[\w./\-]*", "", text)): sys.exit(f"A path of this computer would be shown: {hit.group(0)}")
    return text

def get(path):
    r = console.get("/api/" + path)
    r.raise_for_status()
    return r.json()

DATA, FILES = HERE / "data", HERE / "files"
for d in (DATA, FILES):
    shutil.rmtree(d, ignore_errors=True)
    d.mkdir()
def save(name, obj):
    (DATA / f"{name}.json").write_text(seen(json.dumps(obj, separators=(",", ":"), ensure_ascii=False)), encoding="utf-8")

mode, campaign = get("mode"), get("campaign")
hosts = mode["hosts"]
save("mode", {**mode, "opened": "demo"})
for name in ("graph", "targets", "findings", "engagement", "evidence", "scope", "plan", "requests", "vpn", "known-good", "checks", "kits", "complete"):
    save(name, get(name))
save("campaign", campaign)
save("pages", {"pages": get("pages")["pages"], "text": {p["name"]: get("pages/" + p["name"]) for p in get("pages")["pages"]}})
save("hunt", {h: get(f"hunt?host={h}") for h in ("", *hosts)})
# the case has too few machines to hunt in. The tool's own samples (eight Windows servers, eight Linux servers, six Macs) are saved beside it, for the Hunt page only.
shutil.copytree("examples/sample-fleet", BASE / "practice")
from afa import linux as linux_hosts
eight = TestClient(create_app({"packages": str(BASE / "practice"), "linux": linux_hosts.load("examples/sample-servers")}), base_url="http://127.0.0.1", client=("127.0.0.1", 50000))
def search(look):
    r = eight.post("/api/sweep", json={"indicators": look, "from_analysis": False}, headers={"X-AFA-Token": eight.get("/api/console").json()["token"]}).json()
    while r["state"] == "running":
        time.sleep(0.05)
        r = eight.get("/api/work/" + r["id"]).json()
    if r["state"] != "done": sys.exit(f"The sweep of the practice set: {r}")
    return r["result"]
looks = lambda items: ["\n".join(i["look_for"]) for i in items]
eight_hosts = [*eight.get("/api/mode").json()["hosts"], *(s["host"] for s in eight.get("/api/campaign").json()["servers"])]
hunts = {h: eight.get(f"/api/hunt?host={h}").json() for h in ("", *eight_hosts)}
save("hunt8", {"hosts": eight_hosts, "hunts": hunts, "sweeps": {x: search(x) for x in dict.fromkeys(looks([i for h in hunts.values() for i in h["items"]])) if x}})
kinds = re.findall(r'<option value="(\w*)"', re.search(r'id="rare-kind".*?</select>', (ROOT / "afa/static/index.html").read_text(encoding="utf-8"), re.S).group(0)) or [""]
save("stack", {f"{h}|{k}": get(f"stack?host={h}&kind={k}") for h in ("", *hosts) for k in dict.fromkeys(["", *kinds])})
page = get("investigate")
save("investigate", {"page": {**{k: v for k, v in page.items() if k not in ("token", "runs", "earlier")}, "why_not": "", "why_not_servers": "", "computer": "OPS-WS-04", "folder": "C:\\Cases\\collections", "earlier": []}, **{k: v["states"] for k, v in PLAYED.items()}})
answerer = get("answerer")
save("answerer", {**answerer, "models": []})
views = {}
for h in hosts:
    views[h] = get("host/" + h)
    save("host-" + h, views[h])

# ---- what the pages can start: done once here by the tool, and shown when somebody presses ----------------
clock(15, 40)
before = get("results")
made = {"list": {**before, "files": [f for f in before["files"]]}, "files": {}, "of": {}}
def result(key, **body):
    r = press("results", replace=True, **body)
    made["of"][key] = r
    for f in r["files"]:
        at = ENGAGE / f["name"]
        (FILES / f["name"]).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(at, FILES / f["name"])
        made["files"][f["name"]] = at.stat().st_size
made["of"]["plan"] = PLAN
for f in PLAN["files"]:
    (FILES / f["name"]).parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ENGAGE / f["name"], FILES / f["name"])
    made["files"][f["name"]] = (ENGAGE / f["name"]).stat().st_size
for r in before["results"]:
    if r["id"] == "plan": continue
    for h in (hosts if r["host"] else [""]): result(r["id"] + (f"|{h}" if h else ""), id=r["id"], host=h)
for p in get("pages")["pages"]: result("page|" + p["name"], id="page", page=p["name"])
for f in made["list"]["files"]: f["at"] = Clock.at.timestamp()
save("results", made)
for f in FILES.rglob("*"):          # nothing of this computer in a report either
    if f.is_file() and f.suffix in (".html", ".txt", ".csv", ".json"):
        f.write_text(seen(f.read_text(encoding="utf-8"), "\\\\" if f.suffix == ".json" else "\\"), encoding="utf-8")
save("work", {"verify": press("verify"), "sweep": press("sweep", indicators="", from_analysis=True), "register": press("register/check", rehash=True)})

# ---- the Collect button: made-up second collections, opened by the tool as if its button had brought them ----
from afa import collecting
if {k: tuple(v) for k, v in collecting.CHECKS.items()} != make_runs.CHECKS: sys.exit("The button's checks changed in the tool. Update make_runs.py.")
if sorted(make_runs.HOSTS) != sorted(hosts): sys.exit("The sample case has other hosts now. Update make_runs.py.")
packages = make_runs.packages(ROOT, BASE / "made")
clocks, collector = {}, make_runs.S_VERSION(ROOT)
for (h, check), pkg in packages.items():
    run = BASE / "collections" / f"console-20260502-140400-{h.lower()}-{check}"
    run.mkdir(parents=True)
    pkg.rename(run / "package")
    (run / "job.json").write_text(json.dumps({"host": h, "computer": f"{h}.corp.example", "case_id": mode["case_id"], "started_at": make_runs.NOW}))
    (run / "state.json").write_text(json.dumps({"state": "done", "detail": "package"}))
    page = get(f"collect/{run.name}/host/{h}")
    if not page["custody"]["ok"]: sys.exit(f"{h} {check}: the made-up package does not verify.")
    page["run"]["folder"] = "C:\\Cases\\collections"
    save(f"run-{h}-{check}", page)
    c = json.loads((run / "package/manifest.json").read_text())["clock"]
    clocks[h] = [f"{c['offset_seconds']:,.3f}", f"{c['uncertainty_seconds']:.3f}"]

# ---- Ask: the tool's own rules and its own sentences (see ask_port.py) --------------------
import ask_port
from afa import providers as P, sysmon
from afa.opening import read_case, sources_of
case = read_case(sources_of(ENGAGE))["case"]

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
    r = console.post("/api/ask", json={"question": q, **({"host": h} if h else {})}).json()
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

from afa import casebook, results as made_by
DEMO = {"collector": {"version": collector, "case_id": mode["case_id"], "domain": "corp.example", "clock": clocks, "limits": collecting.NUMBERS}, "decisions": casebook.DECISIONS, "states": eng.STATES, "titles": made_by.TITLES,
        "sample": "C:\\AFA\\examples\\sample-case", "places": [{"name": n, "path": f"C:\\{p}"} for n, p in (("Home folder", "Users\\you"), ("Desktop", "Users\\you\\Desktop"), ("Downloads", "Users\\you\\Downloads"), ("Drive C:", ""))]}
layer = (HERE / "demo_layer.html").read_text(encoding="utf-8")
part = lambda name: re.search(rf"<!--{name}-->\n(.*?)\n<!--/{name}-->", layer, re.S).group(1).replace("{{VERSION}}", VERSION).replace("{{COMMIT}}", COMMIT).replace("{{DEMO}}", json.dumps(DEMO))
put("<title>Air-Gapped Forensic Analyst</title>", "<title>Air-Gapped Forensic Analyst</title>\n" + part("head"))
put("</style>\n</head>", part("style") + "\n</style>\n</head>")
put("</span> Runs locally, sends nothing out</div>", "</span> The real tool runs locally</div>")
put('  <div class="col">\n', '  <div class="col">\n' + part("banner") + "\n")
put("<script>\nconst $ =", part("script") + "\n<script>\nconst $ =")
put("</script>\n</body>", "</script>\n" + part("after") + "\n</body>")
(HERE / "index.html").write_text(html, encoding="utf-8")
total = sum(p.stat().st_size for p in DATA.glob("*.json"))
shutil.rmtree(BASE, ignore_errors=True)
print(f"AFA {VERSION} ({COMMIT}): {len(hosts)} hosts, Ask identical to the tool on {asked:,} questions, data {total // 1024} KB, page {len(html) // 1024} KB")
