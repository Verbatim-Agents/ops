# ops

This repository holds the machinery around the agents:

- the launcher that starts every session inside a sandbox
- the watcher that reads session state
- the Mac half of the weekly fence drill
- the sandbox profiles and the version pins
- the definitions of the scheduled deployments
- the records: `tokens.md`, `runbook.md`, `scorecard/`, `incidents/`, `readouts/` and `removed-parts.md`

The copy that runs lives on the operator's Mac and is never mounted into a session. A change reaches it only through a merged pull request.

Code here runs on the host, outside every sandbox, so no fence catches a mistake in it. Every change is tier 2 and gets its own pull request. Each pull request includes a seeded bad case for what the change should refuse or catch, plus a link to the run where it was refused. An outside engineer reads every change before it is merged.

The rules for the code, the honesty norms and the session workflow are in [AGENTS.md](AGENTS.md).
