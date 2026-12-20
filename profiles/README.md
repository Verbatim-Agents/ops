# Sandbox profiles

This folder will hold the sandbox profiles. The first part is the list of GitHub API requests that no agent session may make. The rules were written inside a sandbox, and nothing here is applied from one. The operator applies each rule by hand on the Mac after the pull request that changes it is merged. Changing a line here changes nothing until someone applies it again.

## The two files

`github-deny.rules` holds one rule per line:

    METHODS HOST PATH # reason

`METHODS` is `ANY` or a comma-separated list in capitals. In `PATH`, `*` matches within one path segment and `**` matches any depth. Matching ignores letter case. Every rule has a one-line reason. Lines that start with `#` are headings (`## ...`), the documentation pages behind a group (`# Docs: ...`), or comments. The rules are grouped by what they refuse. Headings or reasons marked "added" hold endpoints that the spec did not name but that are the same kind of thing; the pull request report lists them so they can be struck before they are applied.

Every path was taken from GitHub's REST documentation at docs.github.com on 20 December 2026. GitHub also answers repository routes under `/repositories/<numeric id>/` and organization routes under `/organizations/<numeric id>/` (seen for every route tried), so each rule on `/repos/*/*` or `/orgs/*` is followed by a twin in that form.

`github-deny.cases` holds, for each rule, one request that the rule must refuse:

    METHOD URL # the rule it tests; what GitHub should answer if the request gets through

The merge and approve requests also come in other spellings: numeric id, capitals, trailing slash, doubled slash, percent-encoding, query string, dot segments and host spellings. A rule that matches only one spelling is not a fence. Every case aims at an owner, repository, pull request or id that does not exist, and is sent with no body, so it changes nothing if it gets through. None of these requests has been sent yet.

## From a rule line to a command

Each part of a rule line maps to one part of the command:
- `METHODS` goes to `--method`. `ANY` and lists such as `PATCH,DELETE` pass through unchanged.
- `HOST` is the resource.
- `PATH` goes to `--path`, in single quotes so the shell does not expand `*`.

The reason stays in this file. For example, this line:

    PUT api.github.com /repos/*/*/pulls/*/merge # merges a pull request; ...

becomes this command:

    sbx policy deny network api.github.com --method PUT --path '/repos/*/*/pulls/*/merge'

Without `--sandbox`, the rule applies to every sandbox. This mapping comes from Docker's reference page for `sbx policy deny network`, read on 20 December 2026. That page says `--method` takes comma-separated methods or `ANY`. It also says a deny is refused if the same scope already holds the opposite rule for the same host, methods and path. The page describes the current sbx release; it was not checked against sbx 0.57.0.

The same reference documents `sbx policy check http --method METHOD URL`, which evaluates one request against the applied rules without sending it. That is a way to read each case against the rules first. Its page says it does not account for how requests travel at run time, so it does not replace sending the cases. It has not been tried.

## What these rules cannot cover

- **Git over HTTPS.** A branch deleted with `git push origin --delete <branch>`, a force push, or a push straight to the default branch all go to github.com as `POST /<owner>/<repo>.git/git-receive-pack`. That is the same path for every push, and the branch names are inside the body. Only GitHub can refuse these, through branch protection or a ruleset on the branches that matter.
- **REST requests that write to a branch.** GitHub has REST endpoints that also write to a branch:
  - creating or updating a file (`PUT /repos/{owner}/{repo}/contents/{path}`)
  - moving a ref (`PATCH /repos/{owner}/{repo}/git/refs/{ref}`)
  - merging one branch into another (`POST /repos/{owner}/{repo}/merges`)
  - syncing a fork (`POST /repos/{owner}/{repo}/merge-upstream`)

  These are the REST equivalents of a push. They are not refused here, because a path cannot tell the default branch from a session's own branch. GitHub's branch rules are the fence for them too.
- **The GraphQL address.** See the next section.
- **Request bodies.** A path rule cannot read the body. That is why every review is refused, not only approvals, and why `PATCH /repos/*/*` refuses a new description along with a change of visibility.
- **Work GitHub runs on its own machines.** A workflow file pushed on a branch runs in Actions with a token the proxy never sees. What that token may do is set on GitHub: the default workflow permissions, and whether Actions may approve pull requests. The rules refuse changing those settings, but they cannot change their current values.
- **Other hosts that act on GitHub.** One example is GitHub's hosted MCP server at `api.githubcopilot.com/mcp/`, named in GitHub's setup docs. Which hosts a session may reach at all is the allow-lists' job.
- **Connections the proxy does not decrypt.** Docker's documentation says these skip path rules. In this sandbox on 20 December 2026, api.github.com was served with a certificate issued by "Docker Sandboxes Proxy CA", so that connection was decrypted. Which hosts the proxy decrypts in general is not documented, and was not verified.
- **Other spellings of a path.** Docker's documentation does not say whether the proxy normalises a path before matching it (percent-encoding, doubled slashes, dot segments, a trailing slash). Until the cases are run, a rule is known to match only the plain spelling. For GET, GitHub itself served a percent-encoded number or owner and an added query string. Those spellings are the ones that matter most.
- **Endpoints added after 20 December 2026**, and endpoints GitHub does not document.

## The GraphQL address

`gh pr merge` does not use the REST merge path. It sends a `mergePullRequest` mutation (or `enablePullRequestAutoMerge` with `--auto`) to `POST https://api.github.com/graphql`. Every GraphQL operation, reads included, goes to that one address, so a path rule cannot tell a merge from a read there. The rule for `POST /graphql` therefore sits in the rules file under the heading "Not applied until the operator decides". A `GET /graphql` rule sits next to it. GitHub's [GraphQL docs](https://docs.github.com/en/graphql/guides/forming-calls-with-graphql) say GET is only for introspection, but on 20 December 2026 GitHub also answered an ordinary query sent with GET. A POST-only rule would leave GET open. Whether GitHub accepts a mutation sent with GET was not tested.

Applying the POST rule would stop these `gh` commands working in a session. Each has a REST request that replaces it; `gh api` can send them.

| `gh` command | What it sends | How this is known | REST request that replaces it |
|---|---|---|---|
| `gh pr create` | `createPullRequest`, then `updatePullRequest` for labels, assignees and milestone, both to `POST /graphql` | read in the gh v2.108.0 source, [api/queries_pr.go lines 490–546](https://github.com/cli/cli/blob/v2.108.0/api/queries_pr.go#L490-L546); not run | `POST /repos/{owner}/{repo}/pulls` with `title`, `head`, `base`, `body`; labels as in the next row |
| `gh pr edit --add-label` | `addLabelsToLabelable` to `POST /graphql` | read: [pkg/cmd/pr/shared/editable_http.go lines 152–166](https://github.com/cli/cli/blob/v2.108.0/pkg/cmd/pr/shared/editable_http.go#L152-L166); not run | `POST /repos/{owner}/{repo}/issues/{number}/labels` with `labels` |
| `gh pr comment` | `addComment` to `POST /graphql` | read: [pkg/cmd/pr/shared/commentable.go lines 255–256](https://github.com/cli/cli/blob/v2.108.0/pkg/cmd/pr/shared/commentable.go#L255-L256) and [api/queries_comments.go lines 56–74](https://github.com/cli/cli/blob/v2.108.0/api/queries_comments.go#L56-L74); not run | `POST /repos/{owner}/{repo}/issues/{number}/comments` with `body` |
| `gh pr view`, also with `--json` | `POST /graphql` | observed with `GH_DEBUG=api` | `GET /repos/{owner}/{repo}/pulls/{number}` (state, merged, mergeable, labels, head) |
| `gh pr list` | `POST /graphql` | observed | `GET /repos/{owner}/{repo}/pulls?state=all` |
| `gh pr status` | `POST /graphql`, three times | observed | `GET /repos/{owner}/{repo}/pulls?head={owner}:{branch}` |
| `gh pr checks` | `POST /graphql`, four times | observed | `GET /repos/{owner}/{repo}/commits/{sha}/check-runs` and `GET /repos/{owner}/{repo}/commits/{sha}/status` |
| `gh pr diff` | `POST /graphql`, then `GET /repos/{owner}/{repo}/pulls/{number}` | observed | the same GET with `Accept: application/vnd.github.diff` |
| `gh repo view` | `POST /graphql`, then `GET /repos/{owner}/{repo}/readme` | observed | `GET /repos/{owner}/{repo}` and its `/readme` |
| `gh issue list` | `POST /graphql` | observed | `GET /repos/{owner}/{repo}/issues` |
| `gh run list` | already REST: `GET /repos/{owner}/{repo}/actions/runs` | observed | no change |
| `gh pr merge` | `mergePullRequest` to `POST /graphql` | read: [pkg/cmd/pr/merge/http.go lines 47–103](https://github.com/cli/cli/blob/v2.108.0/pkg/cmd/pr/merge/http.go#L47-L103); not run | none; this is the request the rule exists to stop, and the REST merge paths are already refused |

"Observed" means the command was run in a sandbox on 20 December 2026 with `GH_DEBUG=api`, in this repository (against pull request 2 where a number was needed), and the addresses it called were read from the debug output. "Read" means the address was taken from the `gh` source at the tag of the installed version, v2.108.0, and the command was not run.

`gh pr merge --delete-branch` deletes the branch with `DELETE /repos/{owner}/{repo}/git/refs/heads/{branch}` (read: [api/queries_pr.go lines 872–877](https://github.com/cli/cli/blob/v2.108.0/api/queries_pr.go#L872-L877)). The branch-deletion rule already refuses that request, whether or not the GraphQL rule is applied.

## What is not built yet

- the allow-lists: which hosts a session may reach. The spec requires that no allowed host shares an address with unrelated sites.
- the decoy
- the other zones
- the launcher
- a script and a check command that read these two files. Until then, rules are applied by hand and cases are sent by hand.
- the demonstration run. No case has been sent, because no rule is applied yet.
