# Air-Gapped Forensic Analyst: live demo

**[Open the demo](https://air-gapped-forensic-analyst-demo.vercel.app/)**. The tool itself is [here](https://github.com/StackedTEN/Air-Gapped-Forensic-Analyst).

This is the tool's own console over the tool's own output, for a made-up intrusion: three Windows hosts (WEB-01, DB-02, DC-01), with an ESXi host, a Linux server, a Mac, vCenter, VPN logs, a Velociraptor collection and an engagement record beside them. No real company, person or evidence is in it.

## What is real and what is not

- **The screens** are the tool's own page. The banner, the footer line and the notes with a bar beside them are the only changes.
- **The findings** were written by the real engine. The Windows, ESXi and Velociraptor samples ship with the tool. The VPN and vCenter logs, the Linux server, the Mac, the light checks and the customer's answers are made up here (`make_samples.py`, `build_demo.py`).
- **The reports and files** were written by the real tool when the demo was built, and open from the page.
- **Ask** gives the same answer as the tool's offline mode, for any question. The build translates the tool's own question rules into the page (`ask_port.py`), then puts thousands of questions to both and stops if one answer differs.
- **Investigate, Hunt the enterprise, Collect machines and Linux, Macs and VMware are simulated.** `make_investigation.py` ran the tool's own loop (`Invoke-AfaSweep.ps1`), and for the servers its own run over SSH (`afa/serverruns.py`), over the made-up machines with a stand-in for the network, and wrote down each step into `recorded/`. The page plays these steps: the lists, the reasons and the numbers are the loop's own. Nothing is contacted. Run it again when the loop changes (it needs PowerShell 7).
- **Collect memory is simulated.** There is no host behind a web page, so the button plays a run: the stages and messages of the real one, faster, and then the result. `make_runs.py` makes the evidence up in the collector's own format. The real engine then reads it, so the result is what the tool says about such evidence. Nothing is contacted and no account is asked for.
- **Hunting** needs at least five machines of one kind. The Hunt page can also show the tool's own samples, eight Windows servers, eight Linux servers and six Macs, all made up, and says so while it does.
- **Reviews and requests** can be changed. That stays in the browser tab.
- **Not here:** collecting from a live host, opening or adding files of your own, sweeping for your own indicators, and the local model that can phrase answers. A press on one of these says that it needs the tool.

## Rebuild after a change to the tool

    pip install -r ../Air-Gapped-Forensic-Analyst/requirements.txt httpx playwright
    python build_demo.py ../Air-Gapped-Forensic-Analyst
    python check_demo.py ../Air-Gapped-Forensic-Analyst

The build rewrites `index.html`, `ask.js`, `data/`, `files/` and `samples/`. It needs Node for the Ask check. The demo's own additions are in `demo_layer.html` (banner, notes) and `demo.js` (the saved answers, the simulated run). The build stops if the console changed in a way that it does not expect.

`check_demo.py` opens every page in a real browser on a laptop and a phone, compares each with the real tool, and presses what can be pressed. Publish only when it ends with "ALL OK".

Vercel publishes `main` as it is, with no build step.
