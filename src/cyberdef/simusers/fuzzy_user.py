from cyberdef.simusers.base_user import BaseUser


class FuzzyUser(BaseUser):
    def __init__(self, application_url: str):
        super(FuzzyUser, self).__init__(application_url)

    def send_requests(self):
        pass

    def health(self):
        pass
