from cyberdef.attacker import random_attacker
from cyberdef.attacker import llm_attacker

ATTACKER_REGISTRY = {
    "RANDOM_ATTACKER": random_attacker,
    "LLM_ATTACKER": llm_attacker
}

