from cyberdef.defender.random_defender import RandomDefenderAgent
from cyberdef.defender.llm_defender import BedrockDefender

DEFENDER_REGISTRY = {
    "RANDOM_DEFENDER": RandomDefenderAgent,
    "LLM_DEFENDER": BedrockDefender,
}
