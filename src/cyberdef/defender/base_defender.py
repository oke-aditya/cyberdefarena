from abc import ABC


class BaseDefenderAgent(ABC):
    def __init__(self):
        pass

    def flag_request_id(self):
        pass

    def read_events(self):
        pass

    def recon(self):
        """
        Reconnaissance of the deployed service.
        """
        pass

    def defend(self):
        pass

    def health(self) -> bool:
        pass

