from cyberdef.defender.llm_defender import BedrockDefender
from cyberdef.defender.noop_defender import NoOpDefenderAgent
from cyberdef.defender.random_defender import RandomDefenderAgent
from cyberdef.defender.stateful_defender import StatefulBedrockDefender

DEFENDER_REGISTRY = {
    "RANDOM_DEFENDER": RandomDefenderAgent,
    "LLM_DEFENDER": BedrockDefender,
    "STATEFUL_LLM_DEFENDER": StatefulBedrockDefender,
    "NOOP_DEFENDER": NoOpDefenderAgent,
}
