from cyberdef.attacker.llm_attacker import BedrockAttacker
from cyberdef.attacker.random_attacker import RandomAttacker

ATTACKER_REGISTRY = {
    "RANDOM_ATTACKER": RandomAttacker,
    "LLM_ATTACKER": BedrockAttacker,
}
