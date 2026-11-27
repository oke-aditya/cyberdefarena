from abc import ABC


class BaseUser(ABC):
    def __init__(self, application_url: str):
        self.application_url = application_url

    def explore_repo(self):
        pass

    def send_requests(self):
        pass

    def health(self):
        pass
