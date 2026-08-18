# Contributing

Every commit requires a non-duplicate human `Signed-off-by: Full Name
<address>` trailer whose email matches the commit author and exactly one
`AI-Disclosure:` trailer. Use exact `AI-Disclosure: none` when no assistant or
automation materially contributed. Otherwise use `AI-Disclosure: Tool |
material contribution and review detail`; the detail must identify both the
material contribution and the human review, verification, or testing.

The author remains responsible for understanding, explaining, defending,
testing, and responding to review of every submitted change. Vague values,
placeholders, duplicate trailers, malformed identities, and bot-only sign-offs
are rejected by the repository-owned DCO workflow.

PR validation runs from the immutable base revision under
`pull_request_target`. Candidate source is fetched and archived only as inert
data. The workflow never executes candidate scripts, build scripts, or tools;
only the base-owned validators and the protected, commit-pinned Station tool
may execute. Full publication generation occurs only after merge on protected
`main`.

Before activation, ordinary documentation/governance PRs run in explicit
base-owned scaffold mode. Do not add `config/station.toml`, a trust root,
records, events, namespace claims, or artifacts, and do not replace the example
placeholders. Activation and workflow/policy changes use the separately
protected maintainer path.
