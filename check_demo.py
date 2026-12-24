#!/usr/bin/env python3
"""Checks the built demo in a real browser before it is published.

    pip install playwright && playwright install chromium
    python check_demo.py /path/to/Air-Gapped-Forensic-Analyst

1. every page opens on a laptop and on a phone: no script error, not wider than the screen, the way back in view
2. every page says what the real tool says about the same evidence
3. Collect memory runs from the press to the result on each host, says at each stage that it is simulated, and asks nothing of any other address
"""
import functools, http.server, re, subprocess, sys, threading, time, urllib.request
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


def plain(text):       # the moment of a review and the note under the button are the demo's own
    text = re.sub(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?\+00:00|reviewed[^\n]{0,60}", "T", text)
    return "\n".join(x for x in text.splitlines() if not x.startswith(("Simulated.", "The collector runs on Windows only")) and x.strip())


def pages(pg, base):
    pg.goto(base)
    pg.wait_for_selector("#nav button[data-host]")
    ids = lambda: pg.evaluate("[...document.querySelectorAll('#nav button[data-v]')].map(b=>b.dataset.v)")
    case, hosts = ids(), pg.evaluate("[...document.querySelectorAll('#nav button[data-host]')].map(b=>b.dataset.host)")
    pg.goto(f"{base}#host/{hosts[0]}/overview")
    pg.reload()
    pg.wait_for_selector(".back-btn", state="attached")
    inside = ids()
    return case + [f"host/{h}/{v}" for h in hosts for v in inside], hosts


def read_all(pg, base, names, look=True):
    out, errors = {}, []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    for name in names:
        pg.goto("about:blank")
        pg.goto(f"{base}#{name}")
        pg.wait_for_function("document.querySelector('#main').innerText.trim().length>20")
        pg.wait_for_timeout(250)
        out[name] = pg.inner_text("#main")
        if look:
            fits, home = pg.evaluate("(()=>{const r=document.querySelector('#homebtn').getBoundingClientRect();return [document.documentElement.scrollWidth<=screen.width||document.documentElement.scrollWidth<=innerWidth&&visualViewport.scale>=1,r.top>=0&&r.bottom<=innerHeight]})()")
            check(f"{name}: fits the screen", fits and pg.evaluate("innerWidth") <= pg.viewport_size["width"])
            check(f"{name}: the way back is in view", home)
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
        for n in names: check(f"{n}: the same as in the tool", plain(ours[n]) == plain(theirs[n]))
        read_all(b.new_context(**sizes["phone"]).new_page(), DEMO, names)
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
