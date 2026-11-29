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
