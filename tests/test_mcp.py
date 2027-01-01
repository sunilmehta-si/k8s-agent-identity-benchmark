import json
import unittest

from agent_identity_bench import mcp


class HeaderTests(unittest.TestCase):
    def test_values_are_encoded_as_in_the_specifications_own_examples(self):
        for text, value in (("us-west1", "us-west1"), ("Hello, 世界", "=?base64?SGVsbG8sIOS4lueVjA==?="),
                            (" padded ", "=?base64?IHBhZGRlZCA=?="), ("line1\nline2", "=?base64?bGluZTEKbGluZTI=?="),
                            ("=?base64?literal?=", "=?base64?PT9iYXNlNjQ/bGl0ZXJhbD89?=")):
            with self.subTest(text=text):
                self.assertEqual(mcp.encode_value(text), value)
                self.assertEqual(mcp.decode_value(value), text)

    def test_a_value_marked_as_base64_that_is_not_has_no_meaning(self):
        for value in ("=?base64?***?=", "=?base64?/w==?="):
            self.assertIsNone(mcp.decode_value(value))
        self.assertEqual(mcp.decode_value("=?base64?="), "=?base64?=")

    def test_a_request_says_its_version_its_method_and_its_tool_twice(self):
        call = mcp.request("tools/call", {"name": "read", "arguments": {}}, 7)
        self.assertEqual((call["id"], call["params"]["name"]), (7, "read"))
        self.assertEqual(call["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"], "2026-07-28")
        self.assertEqual(mcp.headers(call), {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2026-07-28",
                                             "Mcp-Method": "tools/call", "Mcp-Name": "read"})
        self.assertNotIn("Mcp-Name", mcp.headers(mcp.request("tools/list")))

    def test_a_request_about_a_task_names_it_in_a_header(self):
        for method in ("tasks/get", "tasks/cancel"):
            self.assertEqual(mcp.headers(mcp.request(method, {"taskId": "t-1"}))["Mcp-Name"], "t-1")

    def test_a_client_knows_tasks_only_if_it_said_so(self):
        self.assertTrue(mcp.knows_tasks(mcp.request("tools/call", {"name": "read"}, tasks=True)["params"]))
        meta = "io.modelcontextprotocol/clientCapabilities"
        for params in (mcp.request("tools/call", {"name": "read"})["params"], {}, {"_meta": []}, {"_meta": {meta: None}}, {"_meta": {meta: {"extensions": []}}},
                       {"_meta": {meta: {"extensions": {mcp.TASKS: None}}}}):
            with self.subTest(params=params):
                self.assertFalse(mcp.knows_tasks(params))


class CheckTests(unittest.TestCase):
    def refused(self, message, sent):
        with self.assertRaises(mcp.Unacceptable) as caught:
            mcp.check(message, sent)
        return caught.exception.status, caught.exception.code

    def test_what_this_client_sends_is_accepted(self):
        for message in (mcp.request("tools/call", {"name": " odd ", "arguments": {}}), mcp.request("tools/list")):
            self.assertIsNone(mcp.check(message, mcp.headers(message)))

    def test_a_header_that_is_missing_or_says_something_else_is_a_mismatch(self):
        call = mcp.request("tools/call", {"name": "write", "arguments": {}})
        good = mcp.headers(call)
        for header in (mcp.PROTOCOL, mcp.METHOD, mcp.NAME):
            for sent in ({**good, header: "read"}, {k: v for k, v in good.items() if k != header}, {**good, header: "=?base64?*?="}):
                with self.subTest(header=header, sent=sent.get(header)):
                    self.assertEqual(self.refused(call, sent), (400, mcp.HEADER_MISMATCH))

    def test_a_version_this_server_does_not_speak_is_answered_with_the_one_it_does(self):
        old = mcp.request("tools/list")
        old["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"] = "2025-11-25"
        with self.assertRaises(mcp.Unacceptable) as caught:
            mcp.check(old, {**mcp.headers(old), mcp.PROTOCOL: "2025-11-25"})
        self.assertEqual((caught.exception.code, caught.exception.data), (-32022, {"supported": ["2026-07-28"], "requested": "2025-11-25"}))

    def test_what_is_no_request_is_refused_as_such(self):
        for message, code in ((None, mcp.INVALID_REQUEST), ([], mcp.INVALID_REQUEST), ({"jsonrpc": "2.0", "id": 1}, mcp.INVALID_REQUEST),
                              ({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, mcp.INVALID_PARAMS)):
            self.assertEqual(self.refused(message, {}), (400, code))


class StreamTests(unittest.TestCase):
    def test_messages_are_read_from_a_stream_whatever_keeps_it_open(self):
        stream = b": ping\n\nid: 1\ndata:\n\nevent: message\ndata: {\"a\":\ndata: 1}\n\ndata:{\"b\": 2}\r\n\r\ndata: {\"cut\""
        self.assertEqual(list(mcp.events(stream.splitlines(keepends=True))), [{"a": 1}, {"b": 2}])

    def test_a_response_is_found_as_json_and_at_the_end_of_a_stream(self):
        answer = {"jsonrpc": "2.0", "id": 1, "result": {"ok": True}}
        progress = {"jsonrpc": "2.0", "method": "notifications/progress", "params": {}}
        self.assertEqual(mcp.reply("application/json; charset=utf-8", json.dumps(answer).encode()), answer)
        self.assertEqual(mcp.reply("text/event-stream", mcp.event(progress) + mcp.event(answer)), answer)

    def test_an_answer_without_the_response_is_not_taken_for_one(self):
        for kind, body in (("application/json", b"{}"), ("application/json", b"<html>"), ("text/event-stream", b""),
                           ("text/event-stream", mcp.event({"jsonrpc": "2.0", "id": 2, "result": {}}))):
            with self.subTest(body=body), self.assertRaises(ValueError):
                mcp.reply(kind, body)


class ChallengeTests(unittest.TestCase):
    def test_a_challenge_is_read_back_among_others(self):
        written = mcp.challenged(error="invalid_token", resource_metadata="http://a/.well-known/x", scope="a b")
        self.assertEqual(mcp.challenge(["Basic realm=x", written]),
                         {"error": "invalid_token", "resource_metadata": "http://a/.well-known/x", "scope": "a b"})
        self.assertEqual(mcp.challenge(['bearer realm=a, error_description="say \\"please\\""']),
                         {"realm": "a", "error_description": 'say "please"'})
        self.assertEqual((mcp.challenge([]), mcp.challenge(["Basic x=y"]), mcp.challenge(["Bearer"])), ({}, {}, {}))

    def test_metadata_is_where_rfc_9728_puts_it(self):
        for endpoint, where in (("http://a:1/x/mcp", "http://a:1/.well-known/oauth-protected-resource/x/mcp"),
                                ("https://a/", "https://a/.well-known/oauth-protected-resource")):
            self.assertEqual(mcp.metadata_url(endpoint), where)
