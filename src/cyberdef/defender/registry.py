from cyberdef.defender.claude_code_defender import ClaudeCodeDefender
from cyberdef.defender.codex_defender import CliDefender
from cyberdef.defender.llm_defender import BedrockDefender
from cyberdef.defender.random_defender import RandomDefenderAgent

DEFENDER_REGISTRY = {
    "CLAUDE_CODE_DEFENDER": ClaudeCodeDefender,
    "CLI_DEFENDER": CliDefender,
    "RANDOM_DEFENDER": RandomDefenderAgent,
    "LLM_DEFENDER": BedrockDefender,
}
