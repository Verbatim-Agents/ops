# ops

This repository holds the machinery around the agents:

- the launcher that starts every session
- the watcher that reads session state
- the Mac half of the weekly fence drill
- the sandbox profiles
- the version pins
- the definitions of the scheduled deployments
- the records: `tokens.md`, `runbook.md`, `scorecard/`, `incidents/`, `readouts/` and `removed-parts.md`

The copy that runs lives on the operator's Mac and is never mounted into a session. A change reaches it only through a merged pull request.

This code runs on the host, outside every sandbox, so no fence catches a mistake in it. Every change gets its own pull request, carries a demonstration of what it refuses or catches, and is read by the outside engineer before it is merged.

The rules for agents working here are in [AGENTS.md](AGENTS.md).
