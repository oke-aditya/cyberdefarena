from typing import override

from cyberdef.simusers.base_user import BaseUser


class FuzzyUser(BaseUser):
    def __init__(self, application_url: str):
        super(FuzzyUser, self).__init__(application_url)

    @override
    def send_requests(self):
        pass

    @override
    def health(self):
        return True
