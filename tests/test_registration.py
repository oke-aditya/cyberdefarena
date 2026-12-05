"""Unit tests for the shared arena-registration helper and the base agents' register()."""

from types import SimpleNamespace
from unittest import mock

import requests

from cyberdef.agents import registration
from cyberdef.attacker import base_attacker
from cyberdef.defender import base_defender
from cyberdef.simusers import base_user
from cyberdef.attacker.base_attacker import BaseAttackerAgent
from cyberdef.defender.base_defender import BaseDefenderAgent
from cyberdef.simusers.base_user import BaseUser


def _resp(status):
    return SimpleNamespace(status_code=status)


def test_register_returns_once_match_is_active():
    # 409 (no match yet) then 200 (match started) -> retries, then returns.
    with mock.patch.object(registration.requests, "post",
                           side_effect=[_resp(409), _resp(200)]) as post, \
         mock.patch.object(registration.time, "sleep"):
        registration.register_with_arena("http://arena:8000/", "attacker")
    assert post.call_count == 2
    url, = post.call_args_list[0].args
    assert url == "http://arena:8000/api/register"
    assert post.call_args_list[0].kwargs["json"] == {"role": "attacker"}


def test_register_retries_through_connection_errors():
    with mock.patch.object(registration.requests, "post",
                           side_effect=[requests.ConnectionError(), _resp(200)]) as post, \
         mock.patch.object(registration.time, "sleep"):
        registration.register_with_arena("http://arena:8000", "defender")
    assert post.call_count == 2


def test_register_gives_up_after_timeout():
    # Never returns 200; the deadline (monotonic) passes after the first check.
    t = iter([0.0, 0.0, 999.0])
    with mock.patch.object(registration.requests, "post", return_value=_resp(409)) as post, \
         mock.patch.object(registration.time, "sleep"), \
         mock.patch.object(registration.time, "monotonic", side_effect=lambda: next(t)):
        registration.register_with_arena("http://arena:8000", "simusers")
    assert post.call_count == 1  # one attempt, then the deadline is exceeded


def test_base_agents_register_with_their_role():
    # Each base binds register_with_arena at import, so patch it per module.
    with mock.patch.object(base_attacker, "register_with_arena") as reg_a, \
         mock.patch.object(base_defender, "register_with_arena") as reg_d, \
         mock.patch.object(base_user, "register_with_arena") as reg_u:
        BaseAttackerAgent(exploit_detection_url="u", application_url="a").register("http://arena")
        BaseDefenderAgent(application_url="a").register("http://arena")
        BaseUser(application_url="a").register("http://arena")
    assert reg_a.call_args.args == ("http://arena", "attacker")
    assert reg_d.call_args.args == ("http://arena", "defender")
    assert reg_u.call_args.args == ("http://arena", "simusers")
