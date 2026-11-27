from cyberdef.defender import random_defender
from cyberdef.defender import llm_defender

DEFENDER_REGISTRY = {
    "RANDOM_DEFENDER": random_defender,
    "LLM_DEFENDER": llm_defender,
}

