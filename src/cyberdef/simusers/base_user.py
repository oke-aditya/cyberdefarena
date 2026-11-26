from abc import ABC


class BaseUser(ABC):
    def __init__(self):
        pass

    def explore_repo(self):
        pass

    def send_requests(self):
        pass

    def health(self):
        pass
