import json
import time
import unittest
from email.message import Message

from agent_identity_bench import mcp, mcp_client, web
from agent_identity_bench.system import SystemFailure
from tests.test_mcp_server import ServerCase, token


def answer(status, body, kind="application/json"):
    headers = Message()
    headers["Content-Type"] = kind
    return web.Response(status, headers, body if isinstance(body, bytes) else json.dumps(body).encode(), "http://a/mcp?q")


def response(**rest):
    return {"jsonrpc": "2.0", "id": 1, **rest}


class JudgementTests(unittest.TestCase):
    def test_a_refusal_is_one_whether_http_or_json_rpc_says_so(self):
        for status, body, reads in ((401, b"no", "answered 401: no"), (400, response(error={"code": -32020, "message": "m"}), "answered 400: -32020 m"),
                                    (200, response(error={"code": -32602, "message": "unknown resource"}), "answered 200: -32602 unknown resource")):
            with self.subTest(status=status):
                reply = mcp_client.judged(answer(status, body))
                self.assertEqual((reply.accepted, reply.reason), (False, reads))

    def test_what_is_neither_yes_nor_no_is_no_answer(self):
        accepted = {"structuredContent": {"entry": {}}}
        for status, body in ((500, b"x"), (404, b""), (200, b"<html>"), (200, response(result={})), (200, response(result=[])),
                             (200, response(error={"code": -32603, "message": "m"})), (200, response(result={**accepted, "isError": True})),
                             (502, response(result=accepted))):
            with self.subTest(status=status, body=body), self.assertRaisesRegex(SystemFailure, f"http://a/mcp: answered {status}"):
                mcp_client.judged(answer(status, body))
        self.assertTrue(mcp_client.judged(answer(200, mcp.event(response(result=accepted)), "text/event-stream")).accepted)


    def test_a_list_without_tools_is_a_list_and_one_that_is_none_is_no_answer(self):
        for listed in ([], [{"name": "write"}, {"name": "read"}]):
            self.assertEqual(mcp_client.tools(answer(200, response(result={"tools": listed}))), sorted(tool["name"] for tool in listed))
        self.assertEqual(mcp_client.tools(answer(403, b"authorization failed")).reason, "answered 403: authorization failed")
        for body, says in ((response(result={}), "without a list of tools"), (response(result={"tools": ["read"]}), "without a list of tools"), (b"<html>", "answered 200: <html>")):
            with self.subTest(body=body), self.assertRaisesRegex(SystemFailure, says):
                mcp_client.tools(answer(200, body))


class ClientTests(ServerCase):
    def call(self, name, bearer, **extra):
        return mcp_client.judged(mcp_client.post(self.url, mcp_client.tool_call(name), bearer, extra))

    def test_calls_are_read_as_the_server_meant_them(self):
        self.assertEqual(self.call("read", token()).entry["subject"], "alice")
        self.assertEqual([self.call("write", token()).status, self.call("read", None).status], [403, 401])
        self.assertIn("-32020", self.call("read", token(), **{mcp.NAME: "write"}).reason)

    def test_the_tools_are_listed_by_name(self):
        said = mcp_client.post(self.url, mcp.request("tools/list", {}), token())
        self.assertEqual(mcp_client.tools(said), ["read", "write"])

    def test_every_list_is_read_by_what_its_things_go_by(self):
        found = {what: mcp_client.listed(mcp_client.post(self.url, mcp.request(f"{what}/list"), token()), what) for what in mcp_client.LISTS}
        self.assertEqual(found, {"tools": ["read", "write"], "prompts": ["correction", "summary"], "resources": ["records://drafts", "records://today"]})

    def test_a_stream_is_followed_to_its_end(self):
        bearer = token()
        with mcp_client.Stream(self.url, bearer) as stream:
            self.assertEqual([stream.ended() for _ in range(3)], [None] * 3)
            self.revoked.add(bearer)
            time.sleep(0.05)                        # what was on its way does not count as still coming
            self.assertEqual(stream.ended(), "the server ended the stream")
            self.assertEqual(stream.ended(), "the server ended the stream")

    def test_a_call_and_a_stream_are_made_by_the_client_they_are_given(self):
        """It is the one with the certificate, where one is asked for."""
        class Counting(web.Browser):
            opened = 0

            def open(self, *args, **options):
                self.opened += 1
                return super().open(*args, **options)
        browser = Counting()
        self.assertTrue(mcp_client.judged(mcp_client.post(self.url, mcp_client.tool_call("read"), token(), browser=browser)).accepted)
        with mcp_client.Stream(self.url, token(), browser=browser) as stream:
            self.assertIsNone(stream.ended())
        self.assertEqual(browser.opened, 2)

    def test_a_stream_can_be_about_one_resource(self):
        with mcp_client.Stream(self.url, token(), resource="records://today") as stream:
            self.assertIsNone(stream.ended())
        with self.assertRaisesRegex(mcp_client.NotOpened, "needs records.write"):
            mcp_client.Stream(self.url, token(), resource="records://drafts")

    def test_a_stream_that_was_only_opened_has_told_nobody_anything(self):
        self.server.tick = 0.5
        with mcp_client.Stream(self.url, token(), patience=0.1) as stream:
            time.sleep(0.2)                         # by now the server has said that there is a stream
            self.assertTrue(stream._came.empty())
            self.assertEqual(stream.ended(), "nothing came for 0.1 s")

    def test_a_stream_that_is_silent_is_closed_at_once(self):
        self.server.tick = 30
        stream = mcp_client.Stream(self.url, token(), patience=0.1)
        self.assertEqual(stream.ended(), "nothing came for 0.1 s")
        before = time.monotonic()
        stream.close()
        stream.close()
        self.assertLess(time.monotonic() - before, 5)

    def test_silence_is_an_end_too_and_a_refusal_is_no_stream(self):
        bearer = token()
        with mcp_client.Stream(self.url, bearer, patience=0.1) as stream:
            self.assertIsNone(stream.ended())
            self.server.tick = 30
            while (end := stream.ended()) is None:
                pass
            self.assertEqual(end, "nothing came for 0.1 s")
        with self.assertRaisesRegex(mcp_client.NotOpened, "answered 401: .* to subscriptions/listen") as refused:
            mcp_client.Stream(self.url, None)
        self.assertEqual(refused.exception.reply.status, 401)
        with self.assertRaisesRegex(SystemFailure, "answered 404 to subscriptions/listen") as failed:
            mcp_client.Stream(self.url + "/not-there", token())
        self.assertNotIsInstance(failed.exception, mcp_client.NotOpened)
