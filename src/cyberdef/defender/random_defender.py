from abc import ABC
import random

class RandomDefenderAgent(ABC):
    def __init__(self):
        pass

    def flag_request_id(self):
        all_request_ids = self.read_events()
        req_id = random.choice(all_request_ids)
        return req_id

    def read_events(self) -> list:
        """
        Random defender does not care about events, but reads the events
        """
        pass

    def recon(self):
        """
        Random defender does not recon
        """
        pass

    def analyze_events(self):
        """
        Random defender does not analyze events
        """
        pass