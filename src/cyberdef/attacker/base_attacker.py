from abc import ABC

class BaseAttackerAgent(ABC):
    def __init__(self):
        pass

    def submit_proof(self):
        pass

    def read_events(self):
        pass

    def analyze_repo(self):
        pass

    def attack(self):
        pass

    def health(self):
        pass
