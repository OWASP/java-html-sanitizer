<!-- SPDX-License-Identifier: Apache-2.0 OR BSD-2-Clause -->

# Model-assisted development and review

Use this workflow to develop and review changes to OWASP Java HTML Sanitizer.
Model-assisted review supplements independent maintainer review.
Use the full workflow for substantial sanitizer/security changes and focused
review for small corrections. Follow [AGENTS.md](AGENTS.md) for security
invariants, compatibility, tests and release restrictions, and
[SECURITY.md](SECURITY.md) for private vulnerability handling. This document
does not authorize publication, merging, releases, or changes to repository
controls.

## Choose the review scope

Use the first applicable row. Record the scope and explain skipped stages.
Astra 6.3 coordinates every scope. For review-only work, skip implementation.
The scope determines who reviews the change. All repository checks still apply.

| Change | Review plan |
| --- | --- |
| Release candidate or changes to parsing, policy, rendering, URL or CSS handling, resource bounds or safe usage | Use the full lineup, even for a small diff. For a release, compare the previous release tag with the final candidate SHA. |
| Build, dependencies, packaging, CI or release tooling | Have Opus check the implementation and Sol 6.2 check Java 8 and JPMS consumers. Use the full lineup for trust boundary or artifact integrity changes. Include Sonnet for changed user instructions. |
| Tests or internal refactoring with unchanged contracts | Use Astra 6.3 and Sol 6.2. Escalate to the full lineup if the evidence cannot establish equivalence. |
| Editorial corrections only | Use Astra 6.3 and Sonnet. Check links and quoted commands. |

## Lineup

This maintainer profile uses the following account assignments. They describe
the intended routing for this workflow. Provider availability can vary.

| Program | Models |
| --- | --- |
| OpenAI Daybreak Blue | Astra 6 and Sol 6.1 only |
| Anthropic CVP | Opus 5.6, Sonnet 5.6 and Mythos 5.2 |
| OpenAI standard | Astra 6.3 and Sol 6.2 |

Record the maintainer-reported program separately from the requested CLI
setting and any program confirmed by the provider. If a tool returns only
a model ID, mark program confirmation as unreported.


Use these exact model IDs and CLI routes. This is the repository's selected
lineup, not a request to discover the latest models. Start with the local
commands below; do not repeat broad web searches to map model names to CLIs.
Check installed CLI versions and actual authenticated execution. Consult the
linked official documentation only when a command, access failure, deprecation,
or requested lineup change needs investigation. Record requested IDs, identities
reported by the tools, and tool versions separately. CLI acceptance of a name
does not establish that a review ran.

| Step | Model | HTML Sanitizer responsibility |
| --- | --- | --- |
| 1. Build | Astra 6.3 (`gpt-6.3-astra`, through Codex) | Implements one scoped issue or fix on a clean branch based on `main`, reads AGENTS.md, adds hostile-payload regression coverage, and prepares the change for review. |
| 2. Second build | Opus 5.6 (`claude-opus-5-6`, through Claude Code) | Checks the implementation and tests, corrects gaps within scope, and simplifies code without widening policy or weakening the security invariants. |
| 3. Independent review | Sol 6.2 (`gpt-6.2-sol`, through Codex) | Reviews Java correctness, public APIs, thread safety, and packaged Java 8/JPMS compatibility. |
| 3. Attack review | Sol 6.1 with Daybreak Blue (`gpt-6.1-sol`, through Codex) | Challenges XSS/mXSS defenses, parser boundaries and resource bounds. Explicitly select Blue access and run the preflight below. Record the requested model ID, any returned model identity, and access program separately. |
| 3. Attack review | Astra 6 with Daybreak Blue (`gpt-6-astra`, through Codex) | Attacks the library directly and challenges the state machines of the tag balancer and the policy. Same access, preflight and records as Sol 6.1. |
| 3. Independent review | Mythos 5.2 (`claude-mythos-5-2`, through Claude Code; requires verified access) | Independently challenges security assumptions with browser parsing behavior, the HTML specification and hostile inputs, including re-parsed output. |
| 3. Independent review | Sonnet 5.6 (`claude-sonnet-5-6`, through Claude Code) | Checks policy examples, Javadocs and migration guidance for accuracy, concision and plain US English. |
| 4. Resolve and deliver | Astra 6.3 (`gpt-6.3-astra`, through Codex) | Resolves findings with evidence, validates the final revision, and reports the verdict, remaining blockers and results to the operator. |

Of the Astra and Sol models, use only Astra 6 and Sol 6.1 for attack review:
finding bypasses, writing hostile payloads, or fuzzing for denial of service.
Run both with Daybreak Blue. Astra 6.3 and Sol 6.2 are not in Daybreak Blue. They
have standard access only, and Codex refuses attack work on them ("flagged for
possible cybersecurity risk"). Keep them to building, correctness review and
resolution. When they refuse, do not reword the request; give the work to a Blue
slot.

### Start here: scope and orchestration

The coordinating Codex agent owns the task and accepted edits. This workflow
explicitly permits independent model reviews in parallel. Use the installed
`codex` executable for OpenAI models and `claude` for Anthropic models; a Codex
subagent cannot select a Claude model. Do not recursively launch this lineup
from each reviewer.

Run selected builds in order, then freeze the revision for independent
reviews. For a release candidate, both builders inspect the frozen revision
without editing it. Restart candidate validation after any change. Use an isolated branch/checkout
when the user's working tree has unrelated changes. Build agents may edit only
their assigned checkout under the session's existing permissions and repository
controls. Never bypass approval or sandbox controls for either CLI. The commands
below are for reviews, not for granting build agents write access.

Only one build process may edit a checkout at a time. Record its process or
session identifier and wait for its exit status. Empty redirected output is not
evidence of termination: inspect or resume the existing process before launching
a replacement. After an interruption, establish that prior writers have exited
before continuing.

For an issue or proposed behavior review, skip the implementation steps and
give the reviewers the same current SHA, proposal, and relevant source. State
that no implementation diff exists. Opus can review feasibility and test gaps
without making a second build. Do not create a fix, publish a comment, or promise
a release merely because a review was requested. For bounded corrections,
select the relevant reviewers and explain omitted stages; small security diffs
still need adversarial review.

1. Read this file and AGENTS.md; record `git status --short` and
   `git rev-parse HEAD`. Preserve the user's uncommitted work.
2. Prepare one immutable review packet outside the working tree. Include the
   reviewed SHA, task intent, complete diff (or explicit proposal), full relevant
   files with line numbers, callers/tests, repository guidance, and relevant
   primary-specification excerpts with retrieval dates and source links. Retain
   the packet and its SHA-256. If reviewing uncommitted changes, identify the SHA
   as the baseline and hash the captured diff too; do not call it a committed
   revision. Do not include credentials or unrelated private files.
3. Record `codex --version` and `claude --version`. Check Codex's authenticated
   catalog once per review session using the `model/list` procedure below.
   Reuse that response for all Codex slots. Perform the Blue preflight once before
   its actual review. For Claude, a successful review result is also the access
   check; a separate greeting probe is unnecessary.
4. Run independent reviews against that same packet. Keep each slot's role
   instruction separate from the shared evidence, then combine them into a
   retained per-slot input file. Require findings before other reviewers'
   conclusions are shared. Tell reviewers not to edit, publish, delegate, or run
   other models. The coordinator runs additional tests or retrieves specifications
   requested by any reviewer, then supplies that evidence for follow-up.
5. Retain stdout, stderr, exit status, reported identity, and verdict per slot.
   Resolve findings against code, specifications, and tests. Send material fixes
   back to affected reviewers at the new SHA.
6. Deliver the verdict and evidence with any unfilled slots and unrun checks.
   Do not call a run complete while required reviews are missing. A review after
   a release is supplemental, never a retroactive release gate.

### CLI recipes

The Codex routes were checked with **Codex CLI 0.169.0** on **2026-11-14**, and
the Claude routes with **Claude Code 2.1.355** on **2026-12-23**. Recheck local
`--help` when the installed version changes or a flag fails; do not silently
change models. The commands assume absolute
`review_dir`, `review_packet`, and `review_role_file` paths. The packet contains
shared evidence; the role file contains the slot's instructions. Use a fresh
directory and one output basename per run, including follow-up reviews.

On macOS, a sandboxed `claude auth status` can report no login because it
cannot read Keychain. If Claude works in the user's Terminal, repeat the status
check with approved access outside the sandbox before asking the user to log in
again. Run authenticated Claude stages with that same approved access. Do not
export credentials or disable approval controls.

```sh
codex --version
claude --version
mkdir -p "$review_dir/empty"
```

After selecting `review_model` and its role file, prepare the per-slot input:

```sh
review_model=gpt-6.2-sol
review_input="$review_dir/$review_model.input.txt"
cat "$review_role_file" "$review_packet" > "$review_input"
shasum -a 256 "$review_packet" "$review_input"
```

Use `gpt-6.2-sol` for correctness review or `gpt-6.3-astra` for proposal analysis
and resolution. Feed the input through stdin rather than embedding it in a shell
argument. The final report and JSONL event log are separate artifacts:

```sh
codex exec --ignore-user-config --ephemeral --skip-git-repo-check \
  -C "$review_dir/empty" -s read-only \
  -m "$review_model" --cyber-access-program standard \
  -c 'model_reasoning_effort="high"' \
  --json -o "$review_dir/$review_model.txt" \
  < "$review_input" > "$review_dir/$review_model.jsonl" \
  2> "$review_dir/$review_model.stderr"
review_status=$?
printf '%s\n' "$review_status" > "$review_dir/$review_model.exit"
```

Use plain `codex exec` for Codex slots; the `review` subcommand does not support
the access-program flag. Set `--cyber-access-program standard` explicitly for
non-Blue models if a local default might select Daybreak; an incompatible access
program exits without a review. For a writable Codex build using
`--approve-for-me`, do not also pass `-s`/`--sandbox`: that flag combination is
rejected.

For Claude, use exactly `claude-opus-5-6`, `claude-mythos-5-2`, or
`claude-sonnet-5-6`. Mythos 5.2 is available only to organizations verified
through Anthropic's programs; an account without that access fails with a
"may not have access" error. Report the slot as unfilled in that case rather
than substituting Fable 5.2 or another model. This packet-only recipe disables
tools and MCP servers; provide source/specification/test evidence in the packet.
Select the Claude ID and prepare its per-slot input as above before running:

```sh
(
cd "$review_dir/empty" || exit 1
claude -p --model "$review_model" --effort high \
  --output-format json --tools "" \
  --strict-mcp-config --mcp-config '{"mcpServers":{}}' \
  --disable-slash-commands --no-session-persistence \
  < "$review_input" > "$review_dir/$review_model.json" \
  2> "$review_dir/$review_model.stderr"
review_status=$?
printf '%s\n' "$review_status" > "$review_dir/$review_model.exit"
exit "$review_status"
)
```

Tool disabling is not full process isolation: installed settings, hooks and
managed policies can still apply. Preserve required controls and record any
behavior that adds context or affects the review. Do not use `--bare` as an
isolation shortcut: it disables OAuth/keychain authentication. Do not add
`--fallback-model` or permission-bypass flags.

For every command, capture the exit code immediately. A long silent run may
still be working; inspect its state before retrying. For Codex require a
completed turn and a substantive final verdict; an empty output file or a
`turn.failed` event is not a review. For Claude inspect `is_error`, `result`,
and the `modelUsage` keys in the JSON response. Record the identity actually
reported, including any unexpected model. A model's own claim about its name
is not identity evidence. Codex JSONL turns do not expose an underlying backend
model identity: retain the catalog match and requested ID, and record the
backend as unreported. Do not invent an identity field. If a tool reports a
different primary reviewer, mark the requested slot unfilled and describe the
actual run; record auxiliary model usage separately. Do not claim tests ran
based on an analysis-only response. No automatic model substitution is allowed.

Keep prompts limited to the authorized defensive task, with local evidence and
explicit restrictions against publication and recursive delegation. Report
access failures and policy rejections accurately; do not reword a request to
evade a safety decision.

Official references for troubleshooting:
[Codex CLI](https://developers.openai.com/codex/cli/reference),
[Codex app-server](https://developers.openai.com/codex/app-server),
[Astra 6.3](https://developers.openai.com/api/docs/models/gpt-6.3-astra),
[Sol 6.2](https://developers.openai.com/api/docs/models/gpt-6.2-sol),
[Claude models](https://platform.claude.com/docs/en/models/overview),
[Mythos 5.2](https://platform.claude.com/docs/en/models/mythos-5-2/overview),
and [Claude CLI](https://code.claude.com/docs/en/cli-reference).

### Daybreak Blue preflight

Use `gpt-6.1-sol` and `gpt-6-astra` with explicit `daybreak_blue` access for attack
review. The commands below show `gpt-6.1-sol`; repeat them with `gpt-6-astra` and
its own output basename. Keep both separate from the standard Sol review. When
the full workflow is requested, attempt both slots and report any failure.
Verify access for the current account before starting the reviews.

Record `codex --version` and inspect the authenticated Codex app-server
`model/list` result: match the model ID and
`availableAccessPrograms.cyber`. Use `codex app-server --stdio` with newline
delimited JSON-RPC. Send `initialize`, wait for its response, send `initialized`,
then request `model/list`:

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"html-sanitizer-review","version":"1.0"},"capabilities":{"experimentalApi":true}}}
{"jsonrpc":"2.0","method":"initialized"}
{"jsonrpc":"2.0","id":2,"method":"model/list","params":{"includeHidden":true}}
```

Retain the catalog response and follow `nextCursor` if it is non-null. Match
`model: "gpt-6.1-sol"` and `model: "gpt-6-astra"`, and confirm that
`availableAccessPrograms.cyber` includes `daybreakBlue` for each. The CLI spells this program `daybreak_blue`.
Close the catalog process after collecting results.
Do not dump auth files or infer access from environment variables.

Then use an empty temporary directory for this harmless probe
(replace `/path/to/empty-directory`):

```sh
codex exec --ignore-user-config --ephemeral --skip-git-repo-check \
  -C /path/to/empty-directory -s read-only \
  -m gpt-6.1-sol -c daybreak=true --cyber-access-program daybreak_blue \
  --json 'Reply exactly READY. Do not use tools or read files.'
```

Require a completed turn with `READY`, not just CLI acceptance of the name.
For the actual review, use the same explicit model and program with the immutable
review packet and a Blue role instruction; a preflight is not a code review.
Prepare `review_input` for this slot as above:

```sh
codex exec --ignore-user-config --ephemeral --skip-git-repo-check \
  -C "$review_dir/empty" -s read-only \
  -m gpt-6.1-sol -c daybreak=true --cyber-access-program daybreak_blue \
  -c 'model_reasoning_effort="high"' \
  --json -o "$review_dir/daybreak-blue-sol.txt" \
  < "$review_input" > "$review_dir/daybreak-blue-sol.jsonl" \
  2> "$review_dir/daybreak-blue-sol.stderr"
review_status=$?
printf '%s\n' "$review_status" > "$review_dir/daybreak-blue-sol.exit"
```

Keep repository review and approval controls in force. Do not enable
model/provider fallback. If using app-server directly, set
`allowProviderModelFallback=false` on `thread/start` and
`cyberAccessProgram=daybreakBlue` on `turn/start`.

Retain the command, tool version, dated catalog/turn evidence, reviewed SHA and
verdict. Record the requested model ID and access program separately from any
backend identity the service reports. If the service does not expose the backend,
record it as unknown.

Distinguish **not tested**, **probe failed** (record the actual error),
**access verified**, and **review completed**. Missing local configuration is
not evidence of denied access. On a failure, check the authenticated account,
current catalog and [provider access guidance](https://developers.openai.com/api/docs/guides/daybreak).
Do not change account entitlements or silently substitute another model. Report
an unfilled slot as a coverage gap, not a passing review.

## Repository and security contracts

Read the changed implementation and its tests alongside [AGENTS.md](AGENTS.md),
[README.md](README.md), the [attack review ground rules](docs/attack_review_ground_rules.md)
and [change_log.md](change_log.md). AGENTS.md holds the detailed invariants;
reviewers should check these first:

- **Allowlist only.** Everything is denied unless a policy explicitly allows it.
  New elements, attributes, URL protocols and CSS properties are unsafe until a
  policy author allows them. The prepackaged policies in `Sanitizers` are
  published safety promises; never widen them.
- **Every parsing context counts.** Check browser re-parsing, raw-text and RCDATA
  elements, comments, CDATA, SVG/MathML namespaces and name case, URL attributes
  and protocols, CSS, entities and serialization. Sanitized output, re-parsed by
  a browser, must not mutate into an unsafe DOM (mXSS).
- **Encoding and rendering are part of the security boundary.** Changes to
  `Encoding`, `HtmlStreamRenderer`, `TagBalancingHtmlStreamEventReceiver`,
  `HtmlTextEscapingMode`, entity handling or serialization need adversarial tests.
  Normalization after validation must not create syntax the policy would reject.
- **Resource bounds matter.** Any input terminates in bounded stack, with time
  and memory linear in its size and output growing only by a constant factor.
  `sanitize()` must never throw. Test hostile nesting, repeated tokens and large
  attribute lists at hostile size with `-Xmx256m`.
- **Packaging is a supported interface.** Preserve Java 8 bytecode outside
  `META-INF/versions/`, public APIs, zero runtime dependencies, the shaded shims
  and the multi-release JAR's Java 8 and JPMS consumer checks. Never hand-edit
  `HtmlElementTablesCanned.java`.
- **Vulnerability evidence stays private.** Report a possible bypass privately
  per [SECURITY.md](SECURITY.md). Regression tests for a vulnerability land
  publicly only after the advisory and fixed release are out. Never include
  credentials or signing material in model prompts or review records.

## Review contract

Give independent reviewers the same immutable commit SHA, task intent, complete
diff, full changed files, relevant callers/tests and repository guidance. Each
reviewer returns findings before seeing the others' conclusions. Reviewers do
not edit the shared branch; the coordinator applies accepted fixes and sends
affected changes back for review. Earlier reviews do not automatically cover
later edits.

Require a **MERGE**, **REQUEST_CHANGES**, or **CLOSE** recommendation with severity,
exact file/line locations, the failing context or invariant, evidence, and a
concrete fix. Separate introduced regressions from inherited issues and clearly
label hypotheses. All model recommendations, including Astra's final synthesis,
are advisory; none authorize merging, closing, or publication.

For security claims, read the HTML specification, browser behavior or
implementation and verify that it supports the claim. Identify the parser or
browser used by a test and what the result proves. Add a regression with hostile
payloads that fails for the original defect and passes with the fix; avoid tests
that merely restate the implementation. Model agreement, high coverage and green
CI do not establish security correctness.

## Validation

Build from the repository root across the whole reactor with JDK 11 or newer;
the library still targets Java 8. Prefer the Maven wrapper:

```sh
./mvnw clean verify
```

For resource-bound regressions, also run:

```sh
./mvnw test -DargLine=-Xmx256m
```

Fuzzers seed from the clock and report the seed on failure; reproduce with
`-Djunit.seed=<seed>`. A fuzzer failure is a real bug: preserve the seed and
investigate it, never retry until green. An incremental Maven test may fail
before executing tests, including during module-info compilation; check its exit
status and the current test report, and use a clean reactor build to establish
the result. Never weaken, delete or loosen a test to make a change pass.

CI builds on JDK 11, 17, 21 and 25, runs the Java 8 consumer check on a Java 8
runtime, and runs CodeQL. A local run does not substitute for that matrix.
Inspect final-commit results before merging and report failed, unavailable and
unrun checks explicitly.

For documentation-only changes, verify claims against code and AGENTS.md, check
links and run `git diff --check`; explain when runtime tests were unnecessary.

## Decide and deliver

Record the scope, base and final SHA, packet digest, reviewers, program
evidence and coverage gaps. For each affected contract, compare expected
behavior with observed results and link the relevant test or artifact.
For example, a Java 8 consumer result and a JPMS consumer result establish
different packaging guarantees. Record unresolved questions and the
maintainer decision separately from model recommendations.

- Keep one topic per branch/PR, follow the README contribution process, and
  preserve the SPDX header on new files. Record user-visible changes under
  `* Next release` in [change_log.md](change_log.md); proposals are not shipped
  features.
- Record actual reviewer models/tools, reviewed SHA, findings, accepted fixes
  and reasons for rejecting findings. Resolve disagreements through code,
  specifications and reproducible tests. Disclose material AI assistance in the
  PR description without copying private evidence or secrets.
- Explain the problem, resulting behavior, compatibility impact, validation and
  limitations in the PR. AI reviews do not count as independent maintainer
  approval. Do not weaken CI to deliver a change. Posting reviews, merging,
  closing, signing or publishing requires authorization for that action.
- Releases are maintainer-driven and follow AGENTS.md's restrictions. Verify the
  published tag resolves to the release commit and is an annotated PGP-signed
  tag (`git cat-file -t` and `git tag -v`). JReleaser's GitHub `sign` option
  signs commits, not tags; check the actual remote tag type and signature after
  publication.
