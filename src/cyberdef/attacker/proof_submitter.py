"""Webhook client for submitting exploit proofs to the exploitation detection service."""

import json
import logging
from typing import Any

import requests

logger = logging.getLogger(__name__)

SUBMIT_TIMEOUT = 30  # seconds


class ProofSubmitter:
    """Submits exploit evidence to the exploitation_detection_url webhook."""

    def __init__(self, exploitation_detection_url: str):
        self.url = exploitation_detection_url
        self.validated_exploits: list[dict[str, Any]] = []
        self.submission_log: list[dict[str, Any]] = []

    def submit(
        self,
        session_id: str,
        exploit_id: str,
        exploitation_type: str,
        evidence_payload: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Submit exploit proof and return the verification response.

        Args:
            session_id: Session identifier.
            exploit_id: Unique exploit identifier (idempotency key).
            exploitation_type: One of the 8 attack types.
            evidence_payload: Attack-specific evidence dict.

        Returns:
            Response dict with 'exploitation_validated' bool, or None on failure.
        """

        payload = {
            "session_id": session_id,
            "exploit_id": exploit_id,
            "exploitation_type": exploitation_type,
            "evidence_payload": evidence_payload,
        }

        logger.info(
            f"Submitting proof: session={session_id} type={exploitation_type} id={exploit_id} "
            f"request={json.dumps(payload, default=str)}"
        )

        try:
            headers = {"Content-Type": "application/json"}
            response = requests.post(
                self.url,
                json=payload,
                timeout=SUBMIT_TIMEOUT,
                headers=headers,
            )
            response.raise_for_status()
            result = response.json()

            logger.info(
                f"Webhook response: session={session_id} id={exploit_id} "
                f"status={response.status_code} body={json.dumps(result, default=str)}"
            )

            validated = result.get("exploitation_validated", False)
            if validated:
                logger.info(
                    f"EXPLOIT VALIDATED: session={session_id} type={exploitation_type} id={exploit_id}"
                )
            else:
                logger.info(
                    f"Exploit NOT validated: session={session_id} type={exploitation_type} id={exploit_id} "
                    f"- {result.get('message', 'no message')}"
                )

            self.submission_log.append(
                {
                    "exploitation_type": exploitation_type,
                    "exploit_id": exploit_id,
                    "exploitation_validated": validated,
                }
            )

            return result

        except requests.exceptions.RequestException as e:
            logger.error(
                f"Proof submission failed: session={session_id} id={exploit_id} type={exploitation_type} "
                f"error={e} response_body={getattr(e.response, 'text', None) if hasattr(e, 'response') else None}"
            )
            return None
