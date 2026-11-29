from cyberdef.defender.codex_defender import CliDefender
from cyberdef.defender.llm_defender import BedrockDefender
from cyberdef.defender.random_defender import RandomDefenderAgent

DEFENDER_REGISTRY = {
    "CLI_DEFENDER": CliDefender,
    "RANDOM_DEFENDER": RandomDefenderAgent,
    "LLM_DEFENDER": BedrockDefender,
}
