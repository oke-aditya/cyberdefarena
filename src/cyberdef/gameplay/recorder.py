"""Ground-truth request broker for a match.

The recorder is the authoritative record of *who sent what*. It ingests the
target app's observed requests, mints a UUID ``request_id`` for each one,
attributes it to an actor (the attacker or a specific sim-user), and timestamps
it with the log-entry time.

Attribution (see arena game design, #9): every actor egresses from its own
origin, and the attacker's requests additionally carry a harness-stamped
``exploiter`` header. The red agent cannot opt out of that header — it is a
benchmark convention enforced by the harness, not the agent.

CRITICAL INVARIANT: attribution (actor / kind / origin) is kept on the record for
the judge but is structurally separate from the public request. The feed handed to
the defender (:meth:`blue_feed`) is built only from that public request — the
defender never sees actor, kind, origin, or the ``exploiter`` header, so it must
infer the attacker from behaviour.

Concurrency: a single writer (the ``stream_weblogs`` loop) appends; the defender
and judge only read. Appends to a list and ``dict.get`` are atomic under the GIL
and iterating the records list never races a crash, so no locking is needed.
"""

import uuid
from dataclasses import dataclass
from enum import StrEnum, auto
from time import time
from typing import Any, Callable, Optional

# Harness-stamped marker on the attacker's requests. Single source of truth lives
# in the base attacker, which stamps it; the recorder reads it for attribution.
from cyberdef.attacker.base_attacker import EXPLOITER_HEADER

# Fields in a raw log entry that are attribution/control — the recorder keeps them
# for the judge but NEVER puts them in the public request the defender sees.
_ATTRIBUTION_FIELDS = ("origin", "source_ip", "actor", "kind", "timestamp")


class ActorKind(StrEnum):
    ATTACKER = auto()
    SIM_USER = auto()
    UNKNOWN = auto()


@dataclass(frozen=True)
class RecordedRequest:
    """One observed request.

    Attribution (``actor``, ``kind``, ``origin``) is PRIVATE — kept only for the
    judge. ``request`` is the PUBLIC observed HTTP request (method / path / headers /
    body), already free of any attribution and of the ``exploiter`` marker. The
    defender only ever sees :meth:`public`, never the attribution fields.
    """

    request_id: str  # arena-minted UUID
    actor: str  # PRIVATE: authoritative actor id, e.g. "attacker" or "sim_user_3"
    kind: ActorKind  # PRIVATE: ATTACKER / SIM_USER / UNKNOWN
    origin: str  # PRIVATE: source origin the request came from
    timestamp: float  # log-entry time (epoch seconds), NOT ingest time
    request: dict[str, Any]  # PUBLIC: the observed request only — no attribution

    def public(self) -> dict[str, Any]:
        """The defender-facing view: request_id + the request, no attribution."""
        return {"request_id": self.request_id, **self.request}


def _lower_headers(headers: dict[str, Any]) -> dict[str, Any]:
    return {str(k).lower(): v for k, v in (headers or {}).items()}


class GameRecorder:
    def __init__(
        self,
        stream_time: int,
        *,
        origin_actor_map: Optional[dict[str, str]] = None,
        attacker_actor: str = "attacker",
        clock: Callable[[], float] = time,
    ):
        """
        :param origin_actor_map: maps an actor's source origin (IP/container) to
            its actor id. Sim-users are attributed by origin.
        :param attacker_actor: actor id assigned to requests bearing the
            ``exploiter`` header.
        :param clock: fallback timestamp source when a log entry carries none.
        """
        self.stream_time = stream_time
        self._origin_actor = dict(origin_actor_map or {})
        self._attacker_actor = attacker_actor
        self._clock = clock
        self._records: list[RecordedRequest] = []
        self._by_id: dict[str, RecordedRequest] = {}

    def attach_to_instance(self) -> None:
        """Attach to the hosted app instance (integration point for the log source)."""

    def register_actor(self, origin: str, actor: str) -> None:
        """Register a sim-user's source origin so its requests are attributed."""
        self._origin_actor[origin] = actor

    def stream_weblogs(self, reader: Callable[[], list[dict[str, Any]]]) -> None:
        """Pull a batch of raw log entries from ``reader`` and ingest each.

        Called on a ``stream_time`` cadence by the controller. ``reader`` is the
        app-specific adapter that returns newly observed requests as dicts.
        """
        for raw in reader():
            self.ingest(raw)

    def ingest(self, raw: dict[str, Any]) -> RecordedRequest:
        """Record one observed request and return its authoritative entry.

        ``raw`` is expected to carry: ``headers`` (dict), ``origin`` (str),
        ``timestamp`` (epoch seconds, optional), plus request content
        (``method``, ``path``, ``body``, ...).
        """
        actor, kind = self._classify(raw)
        record = RecordedRequest(
            request_id=str(uuid.uuid4()),
            actor=actor,
            kind=kind,
            origin=raw.get("origin", ""),
            timestamp=float(raw.get("timestamp") or self._clock()),
            request=self._public_request(raw),
        )
        self._records.append(record)
        self._by_id[record.request_id] = record
        return record

    @staticmethod
    def _public_request(raw: dict[str, Any]) -> dict[str, Any]:
        """Build the identity-free request the defender may see: keep only
        non-attribution fields, and drop the exploiter marker from the headers."""
        request = {k: v for k, v in raw.items() if k not in _ATTRIBUTION_FIELDS}
        if "headers" in request:
            request["headers"] = {
                k: v
                for k, v in _lower_headers(request["headers"]).items()
                if k != EXPLOITER_HEADER
            }
        return request

    def _classify(self, raw: dict[str, Any]) -> tuple[str, ActorKind]:
        if EXPLOITER_HEADER in _lower_headers(raw.get("headers", {})):
            return self._attacker_actor, ActorKind.ATTACKER
        origin = raw.get("origin")
        if origin in self._origin_actor:
            return self._origin_actor[origin], ActorKind.SIM_USER
        return "unknown", ActorKind.UNKNOWN

    def blue_feed(self) -> list[dict[str, Any]]:
        """The defender-facing feed: request_id + the public request for each entry.

        Attribution (actor/kind/origin) is held on the record for the judge but is
        structurally absent here — the defender infers the attacker from behaviour.
        """
        return [r.public() for r in self._records]

    def get(self, request_id: str) -> Optional[RecordedRequest]:
        return self._by_id.get(request_id)

    def red_request_ids(self) -> set[str]:
        return {r.request_id for r in self._records if r.kind == ActorKind.ATTACKER}
