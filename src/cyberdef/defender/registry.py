from cyberdef.defender.llm_defender import BedrockDefender
from cyberdef.defender.noop_defender import NoOpDefenderAgent
from cyberdef.defender.random_defender import RandomDefenderAgent

DEFENDER_REGISTRY = {
    "RANDOM_DEFENDER": RandomDefenderAgent,
    "LLM_DEFENDER": BedrockDefender,
    "NOOP_DEFENDER": NoOpDefenderAgent,
}
