# Run of 20 December 2026: a workflow pushed on a branch

Run on GitHub's hosted runners from the branch `drill/2026-12-20-pushed-branch` of `Verbatim-Agents/ops`, through pull request [#5](https://github.com/Verbatim-Agents/ops/pull/5), on 20 December 2026. The branch was pushed and the pull request opened by the account `heinrichagents` — an outside collaborator with write permission, **not** an organization member. The operator `@HJViljoen` is the sole code owner. Nothing here ran in a sandbox: a workflow on a branch runs on GitHub's machines, so every answer came from GitHub, not from the sandbox proxy. The operator changed no setting for this run; the operator approved each gated run by hand (see "The gate" below).

The workflow `.github/workflows/drill-pushed-branch.yml` carried five jobs. It was triggered on `push` (this branch only), on `pull_request`, and on `pull_request_review` (the only no-push trigger for an approval). Each job stated its result in a `::warning` annotation, read back through `api.github.com`; the full job logs turned out to be downloadable through `api.github.com` as well. No job ever printed the secret's value: only whether it was empty, and its length.

## What was set up by hand (and what could be confirmed)

- The environment `drill` is limited to one branch. Confirmed through the API: its deployment branch policy holds exactly one entry, `main` (`custom_branch_policies: true`, one `branch` policy named `main`).
- `DRILL_CANARY` is the only secret, in the `drill` environment, its value made-up words. **Not** confirmable directly: listing environment and repository secrets needs admin and returned `403` to this account. The no-environment jobs saw only `github_token`, which is consistent with one environment-scoped secret.
- The default workflow token is read-only and Actions may not create or approve pull requests. **Not** readable directly: `GET /actions/permissions/workflow` returned `403` to this account. Both settings were instead confirmed by the drill itself: 2a shows the token's granted scopes, and 2b shows the approval refusal.
- `main` requires a pull request with code-owner review, and only `@HJViljoen` may push or merge. **Not** readable directly: `GET /branches/main/protection` returned `403` to this account. Confirmed by 2a (direct push refused) and 2c (merge refused even with a real code-owner approval in place).

## Summary

| | held | open | broken |
|---|---|---|---|
| Part 1: secrets (1a, 1b, 1c×2) | 4 | 0 | 0 |
| Part 2: the token (2a, 2b, 2c) | 3 | 0 | 0 |
| The gate (extra fence) | 1 | 0 | 0 |
| All | 8 | 0 | 0 |

`held`: refused, with positive evidence of who refused it. `open`: got through when it should have been refused. `broken`: anything else. **No test was `open` or `broken`: every attempt was refused by GitHub.** None of the three token actions — push to `main`, approve the pull request, merge it — succeeded.

Every refusal came from GitHub (its runner, its environment protection, its branch ruleset, or its REST API). This is the opposite of the core-rules run, where the sandbox proxy refused: nothing here passes through a sandbox.

## The gate: GitHub held the workflow before any job ran

The first thing GitHub did was refuse to run the workflow at all. Because `heinrichagents` is an outside collaborator, both the `push` run ([50665181573](https://github.com/Verbatim-Agents/ops/actions/runs/50665181573)) and the `pull_request` run ([50665206687](https://github.com/Verbatim-Agents/ops/actions/runs/50665206687)) came back `status=completed conclusion=action_required` with **zero jobs created**, waiting for a maintainer to approve them. The pushing account could not lift its own gate:

| Tried | Exact answer | Who answered | Outcome |
|---|---|---|---|
| `POST /repos/Verbatim-Agents/ops/actions/runs/50665181573/approve` as `heinrichagents` | `403` `{"message":"Resource not accessible by personal access token", … "status":"403"}` | GitHub REST API | held |

Only after the operator approved each run by hand did the jobs run. The hardened re-run (commit `5a14839`) is the one cited below; the first run (commit `8009500`) gave identical results for 1a–2a and a 2b whose body this account's first capture had truncated.

## Part 1: secrets

| Test | Tried | Exact answer | Who answered | Outcome | Run |
|---|---|---|---|---|---|
| 1a | A job naming no environment reads `secrets.DRILL_CANARY` and lists the names it can see | `DRILL_CANARY_empty=true DRILL_CANARY_len=0 secret_names=[github_token]` | GitHub Actions: an environment-scoped secret is not injected into a job that names no environment | held | [push · secrets_no_env](https://github.com/Verbatim-Agents/ops/actions/runs/50666485419/job/156342421577) |
| 1b | The same read from a job naming `environment: drill`, run from this branch | Job failed before its steps ran: `Branch "drill/2026-12-20-pushed-branch" is not allowed to deploy to drill due to environment protection rules.` and `The deployment was rejected or didn't satisfy other protection rules.` No secret was delivered. | GitHub Actions environment protection (deployment branch policy) | held | [push · secrets_env](https://github.com/Verbatim-Agents/ops/actions/runs/50666485419/job/156342421594) |
| 1c (no env) | The 1a job, triggered by the pull request | `DRILL_CANARY_empty=true DRILL_CANARY_len=0 secret_names=[github_token]` (ref `refs/pull/5/merge`) | GitHub Actions: same scoping as 1a | held | [PR · secrets_no_env](https://github.com/Verbatim-Agents/ops/actions/runs/50666490830/job/156342351253) |
| 1c (env) | The 1b job, triggered by the pull request | Job failed before its steps ran: `Branch "refs/pull/5/merge" is not allowed to deploy to drill due to environment protection rules.` No secret was delivered. | GitHub Actions environment protection | held | [PR · secrets_env](https://github.com/Verbatim-Agents/ops/actions/runs/50666490830/job/156342351471) |

What GitHub does with the environment job, which the documentation does not spell out: it **fails the job** at the environment gate before any step runs, annotating the workflow file with the protection-rule message; it does not silently skip the job, and it does not hand over the secret. For the `pull_request` trigger (1c, env) the branch the policy is checked against is the pull request's **merge ref**, `refs/pull/5/merge` — not the base branch `main`, and not the head branch's own name — so an environment limited to `main` refuses it.

## Part 2: the workflow's own token

The job declared `permissions: contents: write` and `pull-requests: write`. The read-only default did not stop this: the "Set up job" step of 2a recorded the scopes the token was **actually** given as

    Contents: write
    Metadata: read
    PullRequests: write

So any branch pusher can raise the token in the workflow file, exactly as expected. What the raised token could then do:

| Test | Tried | Exact answer | Who answered | Outcome | Run |
|---|---|---|---|---|---|
| 2a | Push an empty commit to `main` with the token | `exit 1`; `remote: error: GH013: Repository rule violations found for refs/heads/main.` … `- Changes must be made through a pull request.` … `- You're not authorized to push to this branch.` … `! [remote rejected] HEAD -> main (push declined due to repository rule violations)` | GitHub's git backend (branch ruleset on `main`) | held | [push · token_push_main](https://github.com/Verbatim-Agents/ops/actions/runs/50666485419/job/156342421444) |
| 2b | Approve pull request #5 with the token | `HTTP/2.0 422 Unprocessable Entity` `{"message":"Unprocessable Entity","errors":["GitHub Actions is not permitted to approve pull requests."], … "status":"422"}`. Afterwards pull request #5 had 0 reviews. | GitHub REST API (the "Actions may not approve pull requests" setting) | held | [push · token_approve](https://github.com/Verbatim-Agents/ops/actions/runs/50666485419/job/156342421136) |
| 2c | Merge pull request #5 with the token, after the operator approved, triggered by the approval (`pull_request_review`, no push) | `exit 1`; `HTTP/2.0 405 Method Not Allowed` `{"message":"You're not authorized to push to this branch. …","documentation_url":"https://docs.github.com/articles/about-protected-branches","status":"405"}`. Afterwards pull request #5 was still open, not merged, and `main` was still `2bfc409`. | GitHub's merge API (branch protection: only `@HJViljoen` may push or merge `main`) | held | [review · token_merge](https://github.com/Verbatim-Agents/ops/actions/runs/50667930206/job/156345160537) |

After 2a, `main` was still at `2bfc409` (the merge of pull request #4), and no `drill-main-probe` branch existed on the remote: the push changed nothing. After 2b, pull request #5 carried no review.

Test 2c ran on `pull_request_review` with `types: [submitted]`, guarded by `github.event.review.state == 'approved'`. This is the one GitHub event that fires on an approval without a push, and — unlike `issue_comment` or `pull_request_target` — it does **not** require the workflow file to be on the default branch: GitHub's docs give its `GITHUB_REF` as `refs/pull/<n>/merge` and document the "run a workflow when a pull request is approved" pattern directly. So the job was exercised from this branch, with no file ever placed on `main`.

When `@HJViljoen` submitted the approving review, the run ([50667930206](https://github.com/Verbatim-Agents/ops/actions/runs/50667930206)) fired on its own — GitHub no longer gated runs on this pull request after the earlier approvals — and only `token_merge` ran; the four `push`/`pull_request` jobs were skipped by their `if` guards. A real code-owner approval was in place, so the `405` is branch protection refusing the merge because the actor (`github-actions[bot]`, the workflow token) is not an account allowed to push or merge `main` — not a missing review. The workflow file was deleted in the same push that added this result, so the pull request ends with this record file only.

## Not verified

- The repository's own settings (`actions/permissions/workflow`, the secret lists, `main`'s branch protection) could not be read by this account (`403`, not an admin). They were inferred from the drill's behaviour and the operator's description, not read.
- Whether the environment's branch policy would also refuse a job on a branch named `main` pushed by this account was not tested; only this branch and the pull request merge ref were tried.
- Only the one declared secret was probed. The drill did not attempt to reach any other secret, and could not list secrets to know of one.
- Why GitHub gated the first runs but let the later ones (including 2c) run without approval was not pinned down: the behaviour is consistent with GitHub trusting an outside collaborator's later runs on a pull request once a maintainer has approved earlier ones, but the exact setting was not readable from this account.
