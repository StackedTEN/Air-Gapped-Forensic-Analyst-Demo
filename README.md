# Air-Gapped Forensic Analyst: live demo

**[Open the demo](https://air-gapped-forensic-analyst-demo.vercel.app/)**. The tool itself is [here](https://github.com/StackedTEN/Air-Gapped-Forensic-Analyst).

This is the tool's own console over the tool's own output, for a made-up three-host intrusion (WEB-01, DB-02, DC-01) with an ESXi host and a Velociraptor collection beside it. No real company, person or evidence is in it.

## What is real and what is not

- **Real:** the console, and every finding, path, timeline and answer. The engine wrote them from the sample case.
- **Not here:** the engine and the model. This is a static site, so requests are answered from files saved at build time. *Ask* answers prepared questions with the offline planner's real answers, says when it used the closest one, and says so when none fits. The tool on your own machine takes any question.

## Rebuild after a change to the tool

    pip install -r ../Air-Gapped-Forensic-Analyst/requirements.txt httpx
    python build_demo.py ../Air-Gapped-Forensic-Analyst

That rewrites `index.html` and `data/`. The demo's own additions (label, banner, saved-answer layer) are in `demo_layer.html`. The build stops if the console changed in a way the layer does not expect.

Vercel publishes `main` as it is, with no build step.
