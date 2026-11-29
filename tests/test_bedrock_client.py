import unittest
from unittest.mock import Mock, patch

import boto3
from botocore.exceptions import ClientError, ConnectTimeoutError, ReadTimeoutError
from botocore.stub import Stubber

from cyberdef.agents.bedrock import BedrockClient, InvalidModelReply


def reply(text, stop_reason="end_turn"):
    return {
        "stopReason": stop_reason,
        "output": {"message": {"role": "assistant", "content": [{"text": text}]}},
        "usage": {"inputTokens": 5, "outputTokens": 2, "totalTokens": 7},
        "metrics": {"latencyMs": 1},
    }


class BedrockClientTests(unittest.TestCase):
    def test_sdk_accepts_request_and_reassembles_text_without_network(self):
        runtime = boto3.client(
            "bedrock-runtime",
            region_name="us-east-1",
            aws_access_key_id="offline",
            aws_secret_access_key="offline",
        )
        response = reply("one ")
        response["output"]["message"]["content"].append({"text": "answer"})
        with Stubber(runtime) as stub:
            stub.add_response(
                "converse",
                response,
                {
                    "modelId": "test-model",
                    "system": [{"text": "instructions"}],
                    "messages": [{"role": "user", "content": [{"text": "input"}]}],
                    "inferenceConfig": {"maxTokens": 16},
                },
            )
            client = BedrockClient("test-model", runtime=runtime)
            self.assertEqual(
                client.complete("instructions", "input", max_tokens=16), "one answer"
            )
            stub.assert_no_pending_responses()

    @patch("cyberdef.agents.bedrock.boto3.client")
    def test_default_runtime_uses_configured_region_timeout_and_one_attempt(
        self, create_runtime
    ):
        client = BedrockClient("test-model", region_name="us-east-1", timeout_s=4)
        self.assertIs(client.runtime, create_runtime.return_value)
        self.assertEqual(create_runtime.call_args.args, ("bedrock-runtime",))
        config = create_runtime.call_args.kwargs["config"]
        self.assertEqual(create_runtime.call_args.kwargs["region_name"], "us-east-1")
        self.assertEqual((config.connect_timeout, config.read_timeout), (4, 4))
        self.assertEqual(config.retries["total_max_attempts"], 1)

    def test_transport_and_model_deadlines_raise_timeout(self):
        for error in (
            ConnectTimeoutError(endpoint_url="offline"),
            ReadTimeoutError(endpoint_url="offline"),
            ClientError({"Error": {"Code": "ModelTimeoutException"}}, "Converse"),
        ):
            with self.subTest(error=type(error).__name__):
                runtime = Mock()
                runtime.converse.side_effect = error
                with self.assertRaises(TimeoutError):
                    BedrockClient("test-model", runtime=runtime).complete(
                        "rules", "input"
                    )

    def test_permission_failure_remains_an_sdk_error(self):
        runtime = Mock()
        runtime.converse.side_effect = ClientError(
            {"Error": {"Code": "AccessDeniedException"}}, "Converse"
        )
        with self.assertRaises(ClientError):
            BedrockClient("test-model", runtime=runtime).complete("rules", "input")

    def test_empty_or_incomplete_text_is_rejected(self):
        for response in (
            reply("unfinished", "guardrail_intervened"),
            reply(" "),
            {"stopReason": "end_turn"},
        ):
            with self.subTest(response=response):
                runtime = Mock()
                runtime.converse.return_value = response
                with self.assertRaises(InvalidModelReply):
                    BedrockClient("test-model", runtime=runtime).complete(
                        "rules", "input"
                    )
