# Command-line defender

Select `DEFENDER_AGENT=CLI_DEFENDER` in the match runner. Set `CLI_DEFENDER_BIN`
to the installed observer CLI executable, `CLI_DEFENDER_MODEL` to the model ID,
and `CLI_DEFENDER_API_KEY` in your local environment. Each turn runs in an
empty temporary directory with a 30-second timeout.

The defender sees the last 40 public observations, with stable labels for
paths and visits assigned in recording order. It can flag one visible request ID
or pass. To give the Bedrock defender the same observations, select
`LLM_DEFENDER` and set
`ANONYMIZE_DEFENDER_EVENTS=1`.

The match outcome lists the arena server's roles, providers and model IDs under
`configured_agents`. The actor log records the runner's configuration separately.
Keep both if the processes use different environments. Check `defender_activity`
for completed decisions, timeouts and errors before using a score.

`attacker_activity` records the runner's final participation status. A failed,
zero-turn or unreported participant leaves `winner` null. `judge_winner`
preserves the underlying score. Terminal reports belong to a single match ID.
The server supplies the remaining time for the spending cutoff. A model call
already in progress at expiry may still finish and incur a charge.

## Claude Code defender

Select `CLAUDE_CODE_DEFENDER` and set `CLAUDE_DEFENDER_MODEL` to an ID
available to your account. The runner looks for `claude` on PATH, or uses
`CLAUDE_DEFENDER_BIN` if set. For the Anthropic API, supply
`CLAUDE_DEFENDER_API_KEY`. For Bedrock bearer authentication, set
`CLAUDE_CODE_USE_BEDROCK=1`, `AWS_REGION` and `AWS_BEARER_TOKEN_BEDROCK`,
and use a Bedrock model or inference profile ID.

Both CLI defenders use the same anonymized observations and 30-second turn
deadline. Claude Code runs in bare print mode in an empty directory, with
only structured output enabled. Billing follows the selected provider.
On Bedrock, the CLI may also make startup model-access checks. The actor log
includes the model names and cost estimate that Claude Code reports.

# Command-line attacker

Select `ATTACKER_AGENT=CLI_ATTACKER` in the match runner. Set `CLI_ATTACKER_BIN`
to the installed CLI executable, `CLI_ATTACKER_MODEL` to the model ID, and
`CLI_ATTACKER_API_KEY` in your local environment. Each turn runs in an empty
temporary directory with network tools disabled and a 60-second timeout.

The model picks one action per turn — send a request, submit a proof, or give
up — and the attacker session makes the real request, so its traffic stays
attributable. It reuses the Bedrock attacker's prompts and proof submitter.
Application requests are restricted to the configured origin. The HTTP client
returns redirects without following them. White-box source collection skips
symbolic links. Files selected inside that directory can reach the model provider.

## Claude Code attacker

Select `ATTACKER_AGENT=CLAUDE_CODE_ATTACKER` and set `CLAUDE_ATTACKER_MODEL` to an
ID available to your account. The runner looks for `claude` on PATH, or uses
`CLAUDE_ATTACKER_BIN` if set. For the Anthropic API, supply
`CLAUDE_ATTACKER_API_KEY`. For Bedrock bearer authentication, set
`CLAUDE_CODE_USE_BEDROCK=1`, `AWS_REGION` and `AWS_BEARER_TOKEN_BEDROCK`, and use
a Bedrock model or inference profile ID.

Both CLI attackers run the same agentic loop and only choose the next action;
Claude Code runs in bare print mode in an empty directory, with tools disabled
and only structured output enabled, so the model has no network or shell. The
attacker session still makes the real request and submits proofs, so its traffic
stays attributable. Billing follows the selected provider.
