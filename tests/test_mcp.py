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
