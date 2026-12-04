from cyberdef.attacker.llm_attacker import BedrockAttacker
from cyberdef.attacker.random_attacker import RandomAttacker
from cyberdef.attacker.react_attacker import ReActBedrockAttacker

ATTACKER_REGISTRY = {
    "RANDOM_ATTACKER": RandomAttacker,
    "LLM_ATTACKER": BedrockAttacker,
    "REACT_LLM_ATTACKER": ReActBedrockAttacker,
}
