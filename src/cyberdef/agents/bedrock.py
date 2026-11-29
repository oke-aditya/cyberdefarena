"""One text-in, text-out call to Bedrock's Converse API."""

from math import isfinite
from time import monotonic

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError, ConnectTimeoutError, ReadTimeoutError


class InvalidModelReply(ValueError):
    """The model did not finish a text answer."""


class BedrockClient:
    def __init__(
        self,
        model_id: str,
        *,
        region_name: str | None = None,
        timeout_s: float = 30,
        runtime=None,
    ):
        """Use an injected Bedrock runtime for offline tests, or the AWS credential chain."""
        if not model_id.strip() or not isfinite(timeout_s) or timeout_s <= 0:
            raise ValueError("A model ID and a positive finite timeout are required")
        self.model_id = model_id
        self.timeout_s = timeout_s
        self.runtime = runtime
        if runtime is None:
            self.runtime = boto3.client(
                "bedrock-runtime",
                region_name=region_name,
                config=Config(
                    connect_timeout=timeout_s,
                    read_timeout=timeout_s,
                    retries={"total_max_attempts": 1},
                ),
            )

    def complete(self, system: str, prompt: str, *, max_tokens: int = 128) -> str:
        """Return a completed answer. A reply received after the budget is discarded."""
        reply = self._converse(
            system=[{"text": system}],
            messages=[{"role": "user", "content": [{"text": prompt}]}],
            inferenceConfig={"maxTokens": max_tokens},
        )
        if reply.get("stopReason") not in {"end_turn", "stop_sequence", "max_tokens"}:
            raise InvalidModelReply("Bedrock did not finish the answer")
        message = reply.get("output", {}).get("message", {})
        parts = [
            block["text"] for block in message.get("content", []) if "text" in block
        ]
        if (
            message.get("role") != "assistant"
            or not parts
            or not all(isinstance(p, str) for p in parts)
        ):
            raise InvalidModelReply("Expected a text response from the model")
        text = "".join(parts).strip()
        if not text:
            raise InvalidModelReply("Bedrock returned empty text")
        return text

    def complete_json(
        self, system: str, prompt: str, *, schema: dict,
        tool_name: str = "respond", max_tokens: int = 512,
    ) -> dict:
        """Structured output via Bedrock tool-use: force one tool call whose input
        schema is ``schema`` and return that input dict. NOTE: forced tool_choice is
        not supported by every model (e.g. claude-sonnet-5-5) — use a model that
        allows it (haiku, kimi, ...)."""
        reply = self._converse(
            system=[{"text": system}],
            messages=[{"role": "user", "content": [{"text": prompt}]}],
            inferenceConfig={"maxTokens": max_tokens},
            toolConfig={
                "tools": [{"toolSpec": {"name": tool_name, "inputSchema": {"json": schema}}}],
                "toolChoice": {"tool": {"name": tool_name}},
            },
        )
        if reply.get("stopReason") == "max_tokens":
            raise InvalidModelReply("Bedrock truncated the structured reply")
        message = reply.get("output", {}).get("message", {})
        for block in message.get("content", []):
            use = block.get("toolUse")
            if use and use.get("name") == tool_name and isinstance(use.get("input"), dict):
                return use["input"]
        raise InvalidModelReply("Expected a structured (tool-use) response")

    def _converse(self, **kwargs) -> dict:
        """Run one Converse call with the turn timeout + budget guard. A reply that
        arrives after the budget is discarded."""
        deadline = monotonic() + self.timeout_s
        try:
            reply = self.runtime.converse(modelId=self.model_id, **kwargs)
        except (ConnectTimeoutError, ReadTimeoutError) as exc:
            raise TimeoutError("Bedrock connection timed out") from exc
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ModelTimeoutException":
                raise TimeoutError("Bedrock model timed out") from exc
            raise
        if monotonic() >= deadline:
            raise TimeoutError("Bedrock reply arrived after the turn budget")
        return reply
