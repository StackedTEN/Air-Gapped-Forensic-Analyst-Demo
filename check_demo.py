#!/usr/bin/env python3
"""Checks the built demo in a real browser before it is published.

    pip install playwright && playwright install chromium
    python check_demo.py /path/to/Air-Gapped-Forensic-Analyst

1. every page opens on a laptop and on a phone: no script error, not wider than the screen, the way back in view
2. every page says what the real tool says about the same evidence
3. what can be pressed works: a report is written and opens, a review and a request are kept, the packages are hashed, the sweep runs, a press that needs the tool says so
4. Collect memory runs from the press to the result on each host, says at each stage that it is simulated, can be stopped, takes several hosts, and asks nothing of any other address
"""
import functools, http.server, json, re, subprocess, sys, threading, time, urllib.request
from pathlib import Path
from playwright.sync_api import sync_playwright

HERE = Path(__file__).resolve().parent
TOOL_PATH = sys.argv[1] if len(sys.argv) > 1 else str(HERE.parent / "Air-Gapped-Forensic-Analyst")
TOOL = "http://127.0.0.1:8899/"
FINDS = {"WEB-01": "Memory was read", "DB-02": "does not run its own program file", "DC-01": "LSASS was dumped on this host"}
STAGES = ("Starting the collector", "Windows is asking", "Collecting from")
wrong, done = [], 0


def check(what, ok):
    global done
    done += 1
    if not ok:
        wrong.append(what)
        print("WRONG", what)


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a): pass


# text past the edge of the screen, past its own box, or squeezed into a column of a few letters
MEASURE = """W=>{ const bad=[], walk=document.createTreeWalker(document.querySelector('#main')||document.body,NodeFilter.SHOW_TEXT); let n;
  while(n=walk.nextNode()){ const t=n.data.trim(), e=n.parentElement; if(!t||e.closest('svg,script,style,select,textarea')) continue; let p=e, slides=false; while(p){ if(/auto|scroll|hidden/.test(getComputedStyle(p).overflowX)){ slides=true; break; } p=p.parentElement; }
    const r=document.createRange(); r.selectNodeContents(n); const b=r.getBoundingClientRect(), out=e.parentElement.getBoundingClientRect(); if(!b.width) continue;
    if(!slides&&b.right>W+1) bad.push('past the screen: '+t.slice(0,50));
    else if(!slides&&b.right>out.right+2) bad.push('past its box: '+t.slice(0,50));
    else if(t.length>14&&b.width<60&&b.height>90) bad.push('squeezed: '+t.slice(0,50)); }
  return bad; }"""


def plain(text):       # what is the demo's own, or this computer's, is no difference
    text = re.sub(r"/tmp/afa-demo((?:/[\w.\-\[\]]+)*)", lambda m: "C:\\Cases" + m.group(1).replace("/", "\\"), text)
    text = re.sub(re.escape(str(Path(TOOL_PATH).resolve())) + r"((?:/[\w.\-]+)*)", lambda m: "C:\\AFA" + m.group(1).replace("/", "\\"), text)
    text = re.sub(r"(\d+ (?:KB|bytes)), [^\n]+", r"\1", text)
    return "\n".join(x for x in text.splitlines() if not x.startswith("The collector runs on Windows only") and x.strip())


OWN = "document.querySelectorAll('.demo-note,.places [data-place]').forEach(e=>e.remove())"


def pages(pg, base):
    pg.goto(base)
    pg.wait_for_selector("#nav button[data-host]")
    ids = lambda: pg.evaluate("[...document.querySelectorAll('#nav button[data-v]')].map(b=>b.dataset.v)")
    case, hosts = ids(), pg.evaluate("[...document.querySelectorAll('#nav button[data-host]')].map(b=>b.dataset.host)")
    pg.goto(f"{base}#host/{hosts[0]}/overview")
    pg.reload()
    pg.wait_for_selector(".back-btn", state="attached")
    inside = ids()
    theirs = []                                             # the pages of each Linux server, Mac and ESXi host
    for s in pg.evaluate("CAMP.servers.map(s=>s.host)"):
        pg.goto("about:blank")
        pg.goto(f"{base}#server/{s}/v_over")
        pg.wait_for_selector("#nav button[data-v=v_read]", state="attached")
        theirs += [f"server/{s}/{v}" for v in ids() if v.startswith("v_")]
    return case + [f"host/{h}/{v}" for h in hosts for v in inside] + theirs, hosts


def read_all(pg, base, names, look=True):
    out, errors = {}, []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    for name in names:
        pg.goto("about:blank")
        pg.goto(f"{base}#{name}")
        pg.wait_for_function("document.querySelector('#main').innerText.trim().length>20")
        pg.wait_for_timeout(350)
        pg.evaluate(OWN)
        out[name] = pg.inner_text("#main")
        if look:
            fits, home = pg.evaluate("(()=>{const r=document.querySelector('#homebtn').getBoundingClientRect();return [document.documentElement.scrollWidth<=screen.width||document.documentElement.scrollWidth<=innerWidth&&visualViewport.scale>=1,r.top>=0&&r.bottom<=innerHeight]})()")
            check(f"{name}: fits the screen", fits and pg.evaluate("innerWidth") <= pg.viewport_size["width"])
            check(f"{name}: the way back is in view", home)
            bad = pg.evaluate(MEASURE, pg.viewport_size["width"])
            check(f"{name}: no text is squeezed or cut {bad[:2]}", not bad)
    check(f"no script errors {errors[:3]}", not errors)
    return out


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(HERE)))
threading.Thread(target=server.serve_forever, daemon=True).start()
DEMO = f"http://127.0.0.1:{server.server_port}/"
tool = subprocess.Popen([sys.executable, str(HERE / "build_demo.py"), TOOL_PATH, "--serve"])
try:
    for _ in range(120):
        try:
            urllib.request.urlopen(TOOL, timeout=2)
            break
        except OSError:
            if tool.poll() is not None: sys.exit("The tool did not start.")
            time.sleep(1)
    with sync_playwright() as p:
        b = p.chromium.launch()
        sizes = {"laptop": {"viewport": {"width": 1440, "height": 900}}, "phone": p.devices["Pixel 7"]}
        pg = b.new_page(**sizes["laptop"])
        names, hosts = pages(pg, DEMO)
        check("the tool has the same pages", names == pages(b.new_page(**sizes["laptop"]), TOOL)[0])
        ours, theirs = read_all(b.new_page(**sizes["laptop"]), DEMO, names), read_all(b.new_page(**sizes["laptop"]), TOOL, names, look=False)
        for n in names:
            if n not in ("s_start", "s_runs", "s_inv", "s_wide", "s_coll", "s_srv"):       # what was opened and run on this computer, and what only a Windows workstation can start
                check(f"{n}: the same as in the tool", plain(ours[n]) == plain(theirs[n]))
        read_all(b.new_context(**sizes["phone"]).new_page(), DEMO, names)
        for size, options in sizes.items():                  # the reports, as they open from the page
            pg = b.new_context(**options).new_page()
            for f in sorted((HERE / "files").rglob("*.html")):
                pg.goto(DEMO + f.relative_to(HERE).as_posix())
                bad = pg.evaluate(MEASURE, options["viewport"]["width"])
                check(f"{size} {f.name}: no text is squeezed or cut {bad[:2]}", not bad)
        # ---- what can be pressed ----
        cx, asked, errors = b.new_context(**sizes["laptop"]), [], []
        pg = cx.new_page()
        pg.on("request", lambda r: asked.append(r.url))
        pg.on("pageerror", lambda e: errors.append(str(e)))
        def at(name):
            pg.goto("about:blank")
            pg.goto(f"{DEMO}#{name}")
            pg.wait_for_function("document.querySelector('#main').innerText.trim().length>20")
            pg.wait_for_timeout(500)
        at("s_results")
        kinds = pg.evaluate("[...document.querySelectorAll('[data-res]')].map(b=>b.dataset.res)")
        for k in kinds:
            pg.click(f'[data-res="{k}"]')
            pg.wait_for_selector(f'[data-said="{k}"] .runbox:has-text("Written"), [data-said="{k}"] [data-yes]', timeout=15000)
            if pg.query_selector(f'[data-said="{k}"] [data-yes]'):
                pg.click(f'[data-said="{k}"] [data-yes]')
                pg.wait_for_selector(f'[data-said="{k}"] .runbox:has-text("Written")', timeout=15000)
        links = pg.evaluate("[...document.querySelectorAll('#results a')].map(a=>a.href)")
        missing = [u for u in links if cx.request.get(u).status != 200]
        check(f"every written file opens {missing[:3]}", len(links) > 40 and not missing and all("/files/" in u for u in links))
        for name, button, words in (("c_custody", "#ver-go", "Nothing changed since it was collected"), ("c_sweep", "#sw-go", "Indicators"), ("s_add", "#rehash", "Every file is unchanged")):
            at(name)
            pg.click(button)
            pg.wait_for_function("w=>document.querySelector('#main').innerText.includes(w)", arg=words, timeout=15000)
            check(f"{name}: {words}", True)
        at("s_inv")                                          # an investigation, from the press to the answers
        pg.fill("#au-domain", "")
        pg.click("#au-go")
        pg.wait_for_selector("#au-say .runbox.bad")
        check("s_inv: nothing starts without a scope", "in scope" in pg.inner_text("#au-say"))
        pg.fill("#au-domain", "corp.example")
        pg.click("#au-go")
        pg.wait_for_function("document.querySelector('#au-run')&&document.querySelector('#au-run').innerText.includes('asks for nothing')", timeout=15000)
        pg.wait_for_function("document.querySelector('#au-run').innerText.includes('in which ssh and sudo ask')", timeout=30000)
        check("s_inv: Linux, Mac and ESXi belong to it", all(x in pg.inner_text("#au-run") for x in ("app-01", "mac-01", "esx-01")) and not pg.evaluate(MEASURE, 1440))
        pg.wait_for_function("document.querySelector('#au-run').innerText.includes('named by WEB-01')", timeout=60000)
        check("s_inv: the live page fits", not pg.evaluate(MEASURE, 1440))
        pg.wait_for_selector("#complete .find", timeout=90000)
        said = pg.inner_text("#main")
        check("s_inv: it ends with the case and its answers", "It began on WEB-01" in said and "fs-03" in said and "are written" in said)
        at("s_coll")
        pg.click("#au-go")
        pg.wait_for_selector("#au-say .runbox.bad")
        check("s_coll: nothing starts without a machine", "at least one machine" in pg.inner_text("#au-say"))
        pg.fill("#au-host", "db-02")
        pg.click("#au-go")
        pg.wait_for_function("document.querySelector('#au-run')&&document.querySelector('#au-run').innerText.includes('Chosen')", timeout=15000)
        check("s_coll: the live page fits", not pg.evaluate(MEASURE, 1440))
        pg.wait_for_selector("#complete .find", timeout=90000)
        at("s_coll")
        pg.wait_for_selector("#au-run")
        pg.evaluate("document.querySelectorAll('#main details').forEach(d => d.open = true)")
        said = pg.inner_text("#au-run")
        check("s_coll: names what did not come and why", "The collection is done" in said and "fs-03" in said and "lab-99" in said)
        at("s_srv")
        pg.click("#au-go")
        pg.wait_for_selector("#au-say .runbox.bad")
        check("s_srv: nothing starts without a server", "at least one Linux server" in pg.inner_text("#au-say"))
        pg.fill("#au-linux", "deploy@app-01")
        pg.click("#au-go")
        pg.wait_for_function("document.querySelector('#au-run')&&document.querySelector('#au-run').innerText.includes('This demo asks for nothing')", timeout=15000)
        check("s_srv: the live page fits", not pg.evaluate(MEASURE, 1440))
        check("s_srv: no field for a password", not pg.query_selector("input[type=password]"))
        pg.wait_for_selector("#complete .find", timeout=90000)
        at("s_srv")
        pg.wait_for_selector("#au-run [data-servers]")
        said = pg.inner_text("#au-run")
        check("s_srv: what came, what did not, and where it leads", all(x in said for x in ("is done", "app-01", "app-02", "mac-01", "macOS", "esx-01", "vc-01", "the connection ended", "192.0.2.12", "outside the scope")))
        at("s_wide")
        pg.click("#au-go")
        pg.wait_for_function("document.querySelector('#au-run')&&document.querySelector('#au-run').innerText.includes('machines asked')", timeout=30000)
        pg.click("[data-stopauto]")
        pg.wait_for_function("document.querySelector('#au-run').innerText.includes('the operator stopped it')", timeout=15000)
        check("s_wide: Stop ends it", True)
        pg.click("#au-again>summary")
        pg.click("#au-go")
        pg.wait_for_selector("#hunt .find", timeout=120000)
        check("s_wide: it ends with the leads of the 22 machines", "Practice set." in pg.inner_text("#demo-above") and pg.locator("#hunt .find").count() == 34 and "14" in pg.inner_text("#hunt-tests summary") and "Macs and Linux servers" in pg.inner_text("#hunt"))
        pg.evaluate("sessionStorage.clear()")
        at("c_hunt")                                         # the case has too few machines, and the tool's samples show a hunt
        check("c_hunt: says what to do next", "There is not enough here to compare" in pg.inner_text("#hunt"))
        pg.click("text=Show a hunt over 22 machines")
        pg.wait_for_selector("#hunt .find")
        check("c_hunt: the practice set has leads and says what it is", pg.locator("#hunt .find").count() >= 9 and "no part of the case" in pg.inner_text("#demo-above"))
        check("c_hunt: the practice set fits", not pg.evaluate(MEASURE, 1440))
        for k in range(pg.locator("#hunt [data-look]").count()):
            pg.locator("#hunt [data-look]").nth(k).click()
            pg.wait_for_selector("#sw-out .find", timeout=15000)
            check(f"c_sweep: lead {k + 1} is looked for", "Practice set." in pg.inner_text("#demo-above") and not pg.query_selector("#main .runbox.bad"))
            pg.click("#nav [data-v=c_hunt]")
            pg.wait_for_selector("#hunt .find")
        pg.wait_for_function("document.querySelectorAll('#hunt-host option').length===23")
        pg.select_option("#hunt-host", "APP-15")
        pg.wait_for_function("n=>document.querySelectorAll('#hunt .find').length===n", arg=len(json.loads((HERE / 'data/hunt8.json').read_text(encoding='utf-8'))['hunts']['APP-15']['items']))
        pg.select_option("#hunt-host", "mac-06")
        pg.wait_for_function("document.querySelectorAll('#hunt .find').length===4")
        check("c_hunt: one Mac by itself", "com.free.vpn" in pg.inner_text("#hunt"))
        pg.click("text=Back to the case's own machines")
        pg.wait_for_function("document.querySelector('#hunt').innerText.includes('There is not enough here to compare')")
        check("c_hunt: and back to the case", pg.locator("#hunt-host option").count() == 6)
        at("c_findings")
        before = pg.inner_text("#findings .callout p").split(" still to review")[0].split()[-1]
        one = pg.locator("details.find:has(.review):has-text('not reviewed')").first
        fid = one.get_attribute("id")
        one.locator("summary").click()
        pg.click(f'#{fid} [data-say-it="dismissed"]')
        pg.wait_for_selector(f"#{fid} .runbox.bad")          # no reason was given
        pg.fill(f"#{fid} [data-why]", "Our own test")
        pg.click(f'#{fid} [data-say-it="dismissed"]')
        pg.wait_for_function("document.querySelector('#findings').innerText.includes('Set aside after a review')")
        check("a review is kept and counted", pg.inner_text("#findings .callout p").split(" still to review")[0].split()[-1] == str(int(before) - 1))
        at("e_requests")
        pg.fill("#req-what", "The badge reader's log")
        pg.click("#req-go")
        pg.wait_for_function("document.querySelector('#requests').innerText.includes(\"The badge reader's log\")")
        check("a request is added", True)
        for name, press, box in (("s_start", ".places [data-place]", "#start-pick"), ("s_add", ".places [data-place]", "#add-pick")):
            at(name)
            pg.click(press)
            pg.wait_for_function("b=>document.querySelector(b).innerText.includes('no folder behind a web page')", arg=box)
            check(f"{name}: says that it needs the tool", True)
        at("s_start")
        pg.click("[data-open]")
        pg.wait_for_url(DEMO + "**", timeout=15000)
        pg.wait_for_function("document.querySelector('#main').innerText.includes('Case overview')", timeout=15000)
        check("the sample case opens", True)
        at("host/WEB-01/memory")                             # several hosts, and Stop
        pg.click("#cm-box>summary")
        pg.click("#cm-more>summary")
        for x in pg.query_selector_all("#co-hosts input"): x.check()
        pg.click("#cm-go")
        pg.wait_for_function("document.querySelector('#cm-say').innerText.includes('Collecting from 3 hosts')", timeout=15000)
        check("several hosts in one run", pg.inner_text("#cm-say").count("not finished yet") == 3)
        pg.click("[data-stoprun]")
        pg.wait_for_function("document.querySelector('#cm-say').innerText.includes('Nothing was collected from these 3 hosts')", timeout=15000)
        check("Stop ends it", pg.inner_text("#cm-say").count("stopped by the operator") >= 3)
        pg.click("#homebtn")
        pg.evaluate("show('s_runs')")
        pg.wait_for_function("document.querySelector('#runs').innerText.includes('Collection from 3 hosts')")
        check("What runs lists it", True)
        check(f"no script errors while pressing {errors[:3]}", not errors)
        check("nothing outside is asked", all(u.startswith((DEMO, "data:", "blob:", "about:")) for u in asked))
        cx.close()

        for size, options in sizes.items():
            for host in hosts:
                cx, asked = b.new_context(**options), []
                pg = cx.new_page()
                pg.on("request", lambda r: asked.append(r.url))
                pg.goto(f"{DEMO}#host/{host}/memory")
                pg.wait_for_selector("#cm-demo", state="attached")
                if not pg.is_visible("#cm-go"): pg.click("#cm-box>summary")
                pg.click("#cm-go")
                seen = set()
                for _ in range(80):
                    pg.wait_for_timeout(400)
                    if pg.query_selector("#main .shown"): break
                    text = pg.inner_text("#cm-say") if pg.query_selector("#cm-say") else ""
                    for s in STAGES:
                        if s in text and s not in seen:
                            seen.add(s)
                            check(f"{size} {host}: '{s}' says it is simulated", "Simulated." in text)
                body = pg.inner_text("#main")
                check(f"{size} {host}: all three stages", len(seen) == 3)
                check(f"{size} {host}: the result opens, is labelled and shows the finding", "Simulated second collection." in body and FINDS.get(host, "").lower() in body.lower())
                check(f"{size} {host}: nothing outside is asked", all(u.startswith((DEMO, "data:", "blob:")) for u in asked))
                cx.close()
finally:
    tool.terminate()
print("ALL OK" if not wrong else f"{len(wrong)} WRONG", f"({done} checks, {len(names)} pages)")
sys.exit(bool(wrong))
