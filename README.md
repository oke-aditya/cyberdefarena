# Command-line agents

Four agents that plug into the registries: `CLI_ATTACKER` and `CLI_DEFENDER` (Codex CLI), and
`CLAUDE_CODE_ATTACKER` and `CLAUDE_CODE_DEFENDER` (Claude Code). They reuse the Bedrock attacker
loop and defender turn; only the model client changes. Each turn runs the CLI once in an empty
temporary directory with tools and network off. The CLI only picks the action, and Python makes
the request, so the attacker's `exploiter` header stays on its traffic.

The two attackers keep their requests on the app's origin and don't follow redirects. The two
defenders see the same view as `LLM_DEFENDER`.

## Codex

Select `ATTACKER_AGENT=CLI_ATTACKER` or `DEFENDER_AGENT=CLI_DEFENDER`. Set `CLI_ATTACKER_BIN` /
`CLI_DEFENDER_BIN` to the `codex` executable, `CLI_ATTACKER_MODEL` / `CLI_DEFENDER_MODEL` to the
model ID, and `CLI_ATTACKER_API_KEY` / `CLI_DEFENDER_API_KEY` to an OpenAI API key. Turns time out
after 60 s (attacker) and 30 s (defender).

## Claude Code

Select `ATTACKER_AGENT=CLAUDE_CODE_ATTACKER` or `DEFENDER_AGENT=CLAUDE_CODE_DEFENDER` and set
`CLAUDE_ATTACKER_MODEL` / `CLAUDE_DEFENDER_MODEL`. The agents use `claude` on PATH, or
`CLAUDE_ATTACKER_BIN` / `CLAUDE_DEFENDER_BIN`. For the Anthropic API, set
`CLAUDE_ATTACKER_API_KEY` / `CLAUDE_DEFENDER_API_KEY`. For Bedrock, set
`CLAUDE_CODE_USE_BEDROCK=1`, `AWS_REGION` and `AWS_BEARER_TOKEN_BEDROCK`, and use a Bedrock model
or inference profile ID. The agents log lists the models Claude Code used and its cost estimate.
