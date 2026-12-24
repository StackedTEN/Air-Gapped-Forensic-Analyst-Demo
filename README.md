# Air-Gapped Forensic Analyst: live demo

**[Open the demo](https://air-gapped-forensic-analyst-demo.vercel.app/)**. The tool itself is [here](https://github.com/StackedTEN/Air-Gapped-Forensic-Analyst).

This is the tool's own console over the tool's own output, for a made-up intrusion: three Windows hosts (WEB-01, DB-02, DC-01), with an ESXi host, a Linux host, vCenter, VPN logs, a Velociraptor collection and an engagement record beside them. No real company, person or evidence is in it.

## What is real and what is not

- **The screens** are the tool's own page. The banner, the footer line and the notes marked "Simulated" are the only changes.
- **The findings** were written by the real engine. The Windows, ESXi and Velociraptor samples ship with the tool. The VPN, Linux and vCenter logs are made by `make_samples.py` here.
- **Ask** gives the same answer as the tool's offline mode, for any question. The build translates the tool's own question rules into the page (`ask_port.py`), then puts thousands of questions to both and stops if one answer differs.
- **Collect memory is simulated.** There is no host behind a web page, so the button plays a run: the stages and messages of the real one, faster, and then the result. `make_runs.py` makes the evidence up in the collector's own format. The real engine then reads it, so the result is what the tool says about such evidence. Nothing is contacted and no account is asked for.
- **Not here:** collecting from a live host, the local model that can phrase answers, and the reports. Those need the tool on your own machine. Volatility output is read beside one host, not a case, so it isn't shown.

## Rebuild after a change to the tool

    pip install -r ../Air-Gapped-Forensic-Analyst/requirements.txt httpx
    python build_demo.py ../Air-Gapped-Forensic-Analyst
    python check_demo.py ../Air-Gapped-Forensic-Analyst

That rewrites `index.html`, `ask.js`, `data/` and `samples/`. It needs Node for the Ask check. The demo's own additions (banner, notes, saved answers, the simulated run) are in `demo_layer.html`. The build stops if the console changed in a way the layer does not expect.

`check_demo.py` opens every page in a real browser (Playwright with Chromium) on a laptop and a phone, compares each with the real tool, and presses Collect memory on every host. Publish only when it ends with "ALL OK".

Vercel publishes `main` as it is, with no build step.
