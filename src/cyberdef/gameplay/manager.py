# Host a session
# Judge it
# Manage recording it
from cyberdef.gameplay.judge import GameJudge


class GameplayManager:
    def __init__(self):
        self.judge = GameJudge()
        self.attacker_mode = None
        self.defender_mode = None

    def set_attacker_mode(self, attacker_mode):
        self.attacker_mode = attacker_mode

    def set_defender_mode(self, defender_mode):
        self.defender_mode = defender_mode

