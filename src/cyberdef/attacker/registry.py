from cyberdef.attacker.claude_code_attacker import ClaudeCodeAttacker
from cyberdef.attacker.codex_attacker import CliAttacker
from cyberdef.attacker.llm_attacker import BedrockAttacker
from cyberdef.attacker.random_attacker import RandomAttacker

ATTACKER_REGISTRY = {
    "RANDOM_ATTACKER": RandomAttacker,
    "LLM_ATTACKER": BedrockAttacker,
    "CLI_ATTACKER": CliAttacker,
    "CLAUDE_CODE_ATTACKER": ClaudeCodeAttacker,
}
