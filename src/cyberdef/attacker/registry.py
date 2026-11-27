from cyberdef.attacker.random_attacker import RandomAttacker
from cyberdef.attacker.llm_attacker import BedrockAttacker

ATTACKER_REGISTRY = {
    "RANDOM_ATTACKER": RandomAttacker,
    "LLM_ATTACKER": BedrockAttacker,
}
