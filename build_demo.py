#!/usr/bin/env python3
"""Build the public demo from the real tool.

The demo is the tool's own console (afa/static/index.html) over the tool's own output
for the SYNTHETIC sample case. Nothing is redrawn by hand: this script opens the case with
the real engine, saves what each console request returns, and adds a small layer that
answers those requests from the saved files, because a static site has no engine behind it.

    pip install -r <tool>/requirements.txt httpx
    python build_demo.py /path/to/Air-Gapped-Forensic-Analyst

Writes index.html and data/*.json. No real evidence, no model, no network.
"""
import json, os, re, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else os.environ.get("AFA_REPO", HERE.parent / "Air-Gapped-Forensic-Analyst")).resolve()
if not (ROOT / "afa").is_dir():
    sys.exit(f"Tool repo not found at {ROOT}. Usage: python build_demo.py <path-to-Air-Gapped-Forensic-Analyst>")
os.chdir(ROOT)
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient
from afa.esxi import load as load_esxi
from afa.gui import create_app

VERSION = re.search(r'__version__\s*=\s*"([^"]+)"|^version\s*=\s*"([^"]+)"',
                    (ROOT / "afa/__init__.py").read_text() + "\n" + (ROOT / "pyproject.toml").read_text(), re.M)
VERSION = next(g for g in VERSION.groups() if g)
COMMIT = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()

api = TestClient(create_app({"packages": "examples/sample-case", "velociraptor": Path("examples/sample-velociraptor"),
                             "esxi": load_esxi([Path("examples/sample-esxi")])}))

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

# ---- Ask: the real offline planner's answer to each prepared question -------------------
C2 = [x["value"] for x in campaign["shared_indicators"].get("c2", [])]
CASE_Q = """How did the attacker move between hosts?|Which host was patient zero?|Were the host clocks in sync?
What happened in this case? Give me a summary.|Give me an overview of the campaign.|What was the root cause?|How did the attacker get in?
Which host should we work on first?|What should we do now?|How do we contain this?|What should we block?|Which IPs should be blocked?
What was the collection coverage?|Did we collect far enough back on every host?|Which hosts should we collect next?|Which machines have not been collected?
Map this incident to MITRE ATT&CK.|Which ATT&CK techniques were used?|Build a timeline of the compromise.|What happened, in order?
What do the hosts have in common?|Which indicators are shared between hosts?|Which accounts were reused?
What is rare on these hosts?|Which services are rare across the hosts?|What stands out without any threat intel?
Was LSASS dumped anywhere?|Were credentials dumped on any host?|What does the live memory show?|Which hosts have code that was changed in memory?
What would be lost in a reboot?|What does Sysmon show?|What happened on the ESXi hosts?|Were snapshots removed?|Which virtual machines were powered off?
Did they come in through the VPN?|Any unusual logons between hosts?|Was RDP remote access used between hosts?|Were explicit credentials used to reach another host?
Sweep the hosts for the indicators in this case.|Were any passwords stolen?|Was ransomware used?|How do we evict the attacker?|Did the attacker use malware?|Was data exfiltrated?|How did the attacker establish persistence?|Is there command-and-control activity?|Did they try to cover their tracks?|Were shadow copies deleted?|Which domain controller was compromised?""".replace("\n", "|").split("|")
HOST_Q = """How did the attacker establish persistence?|Is there command-and-control activity?|Map this incident to MITRE ATT&CK.|What programs ran?|Build a timeline of the compromise.
Give me a triage summary of this host.|What was the root cause?|What suspicious processes executed?|What spawned the malicious process?|Any anomalous process lineage?
Were any new user accounts created?|Are there malicious scheduled tasks?|What services were installed?|Is there WMI subscription persistence?
Did they try to cover their tracks?|Was the event log cleared?|Were shadow copies deleted?|Was any file timestomped?|Was there any LOLBin abuse?
Show decoded PowerShell script blocks.|What does the PowerShell engine log show?|Was data exfiltrated?|How much data did each program send?|Were files encrypted by ransomware?
Which attacker tools were used?|Any privilege escalation?|Was there Kerberoasting?|Any sign of DCSync?|Who was added to Domain Admins?|Was LSASS dumped on this host?
What does the live memory show?|Was code changed in memory?|What would be lost in a reboot?|Was there any process injection on this host?|Any sign of DLL sideloading or unsigned module loads?
Which security packages are loaded into LSASS?|What does Amcache show?|What does prefetch show about execution?|What is in the shimcache?|When were malicious files first written to disk?
Was anything downloaded through the browser?|Any USB or removable device activity?|What did Microsoft Defender detect?|Any inbound RDP sessions?|Which file shares were accessed?
Were explicit credentials used to reach another host?|What failed logons were there?|Show the DNS queries per process.|Is anything beaconing on this host?|Which files were deleted?
Which sources were denied or locked?|What stands out without any threat intel?|Were any passwords stolen?|Was ransomware used?|Did the attacker use malware?""".replace("\n", "|").split("|")

answers, index = [], {}
def answer(question, host=""):
    r = api.post("/api/ask", json={"question": question, **({"host": host} if host else {})}).json()
    a = {"text": r["text"], "grounded": r["grounded"], "tool_calls": r["tool_calls"]}
    key = json.dumps(a, sort_keys=True)
    if key not in index:
        index[key] = len(answers)
        answers.append(a)
    return index[key]

names, accounts = {}, set()
def walk(o):
    if isinstance(o, dict):
        for v in o.values(): walk(v)
    elif isinstance(o, list):
        for v in o: walk(v)
    elif isinstance(o, str):
        for rx in (r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", r"\b[A-Fa-f0-9]{40}\b|\b[A-Fa-f0-9]{64}\b", r"\b[\w-]+\.(?:exe|dll|ps1|bat|vbs|sys)\b"):
            for m in re.findall(rx, o): names[m.lower()] = m
for h in hosts:
    walk(views[h]["rootcause"]); walk(views[h]["attack"])
walk(campaign["shared_indicators"])
for h in campaign["hosts"]:
    accounts |= {a.lower() for a in h.get("accounts", [])}
for a in accounts: names[a] = a

# A question the offline planner has no specific tool for gets its general summary. That is right for
# "give me a summary" and wrong for "was data exfiltrated?", so those are left out of the prepared list.
def prepared(questions, host=""):
    general = {t["name"] for t in answers[answer("zzz", host)]["tool_calls"]}
    keep = []
    for q in filter(None, questions):
        i = answer(q, host)
        if {t["name"] for t in answers[i]["tool_calls"]} != general or re.search("summary|overview|patient zero|root cause|get in", q):
            keep.append([q, i])
    return keep

ask = {"case": {"q": prepared(CASE_Q), "names": {k: answer(f"Where else does {v} appear?") for k, v in sorted(names.items())}},
       "hosts": {h: {"q": prepared(HOST_Q, h), "names": {k: answer(f"What evidence connects to the indicator {v}?", h) for k, v in sorted(names.items()) if k not in accounts}} for h in hosts}}
ask["case"]["host"] = {h.lower(): answer(f"What happened on {h}?") for h in hosts}
ask["answers"] = answers
save("ask", ask)

# ---- the console itself, with the demo layer added ----------------------------------------
html = (ROOT / "afa/static/index.html").read_text(encoding="utf-8")
def put(old, new):
    global html
    if html.count(old) != 1:
        sys.exit(f"The console changed: expected exactly one {old!r}, found {html.count(old)}. Update build_demo.py.")
    html = html.replace(old, new)

layer = (HERE / "demo_layer.html").read_text(encoding="utf-8")
part = lambda name: re.search(rf"<!--{name}-->\n(.*?)\n<!--/{name}-->", layer, re.S).group(1).replace("{{VERSION}}", VERSION).replace("{{COMMIT}}", COMMIT)
put("<title>Air-Gapped Forensic Analyst</title>", "<title>Air-Gapped Forensic Analyst</title>\n" + part("head"))
put("</style>\n</head>", part("style") + "\n</style>\n</head>")
put("      <h1>Forensic Analyst</h1>\n    </div>", "      <h1>Forensic Analyst</h1>\n    </div>\n" + part("badge"))
put("</span> runs locally · no egress</div>", "</span> the real tool runs locally · no egress</div>")
put('  <main id="main"></main>', '  <div class="demo-col">\n' + part("banner") + '\n  <main id="main"></main>\n  </div>')
put("<script>\nconst $ =", part("script") + "\n<script>\nconst $ =")
(HERE / "index.html").write_text(html, encoding="utf-8")
total = sum(p.stat().st_size for p in DATA.glob("*.json"))
print(f"AFA {VERSION} ({COMMIT}): {len(hosts)} hosts, {len(answers)} distinct answers, {len(names)} named indicators, data {total // 1024} KB, page {len(html) // 1024} KB")
