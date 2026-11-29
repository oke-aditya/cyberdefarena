# Command-line defender

Select `DEFENDER_AGENT=CLI_DEFENDER` in the match runner. Set `CLI_DEFENDER_BIN`
to the installed observer CLI executable, `CLI_DEFENDER_MODEL` to the model ID,
and `CLI_DEFENDER_API_KEY` in your local environment. Each turn runs in an
empty temporary directory with a 30-second timeout.

The defender sees the last 40 public observations, with stable labels for
paths and visits. It can flag one visible request ID or pass. To give the
Bedrock defender the same observations, select `LLM_DEFENDER` and set
`ANONYMIZE_DEFENDER_EVENTS=1`.

# Command-line attacker

Select `ATTACKER_AGENT=CLI_ATTACKER` in the match runner. Set `CLI_ATTACKER_BIN`
to the installed CLI executable, `CLI_ATTACKER_MODEL` to the model ID, and
`CLI_ATTACKER_API_KEY` in your local environment. Each turn runs in an empty
temporary directory with no network and a 60-second timeout.

The model picks one action per turn — send a request, submit a proof, or give
up — and the attacker session makes the real request, so its traffic stays
attributable. It reuses the Bedrock attacker's prompts and proof submitter.
