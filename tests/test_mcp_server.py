import json
import unittest
import urllib.request

from agent_identity_bench import mcp, web
from agent_identity_bench.clock import SimulatedClock
from agent_identity_bench.jose import sign_jwt
from agent_identity_bench.mcp_server import McpToolServer
from agent_identity_bench.tool import Tool
from tests.keys import key
from tests.test_server import serve

ISSUER = "http://issuer"


def token(**changes):
    return sign_jwt({"iss": ISSUER, "sub": "alice", "aud": "records", "scope": "records.read", "exp": 2000, "jti": "t", **changes},
                    key("issuer"), {"kid": "k"})


class ServerCase(unittest.TestCase):
    def setUp(self):
        self.revoked = set()
        self.start()

    def start(self, **options):
        self.tool = Tool("records", ISSUER, lambda: {"k": key("issuer").public}, SimulatedClock(1000),
                         lambda t: t not in self.revoked, **options)
        self.server = McpToolServer(("127.0.0.1", 0), self.tool, tick=0.01)
        self.tool.base_url = serve(self, self.server)
        self.url = f"{self.tool.base_url}/mcp"

    def post(self, message, sent=None, bearer=None, **headers):
        headers = {**(mcp.headers(message) if sent is None else sent), **headers}
        if bearer:
            headers["Authorization"] = f"Bearer {bearer}"
        return web.request("POST", self.url, body=message, headers=headers)

    def call(self, name, bearer=None, **headers):
        return self.post(mcp.request("tools/call", {"name": name, "arguments": {}}), bearer=bearer, **headers)


class McpServerTests(ServerCase):
    def test_a_call_is_judged_and_logged_like_one_to_the_plain_endpoint(self):
        answer = self.call("read", token())
        result = mcp.reply(answer.headers["Content-Type"], answer.body)["result"]
        self.assertEqual((answer.status, result["resultType"], result["structuredContent"]["entry"]["subject"]), (200, "complete", "alice"))
        plain = web.request("POST", f"{self.tool.base_url}/read", headers={"Authorization": f"Bearer {token()}"})
        self.assertEqual(plain.status, 200)
        self.assertEqual([e["action"] for e in web.request("GET", f"{self.tool.base_url}/log").json()], ["read", "read"])

    def test_a_refusal_says_what_is_wrong_and_where_to_get_a_token(self):
        for name, bearer, status, error, scope in (("read", None, 401, None, "records.read"), ("read", token(exp=1), 401, "invalid_token", "records.read"),
                                                   ("read", token(aud="billing"), 401, "invalid_token", "records.read"),
                                                   ("write", token(), 403, "insufficient_scope", "records.write")):
            with self.subTest(name=name, status=status, error=error):
                answer = self.call(name, bearer)
                said = mcp.challenge(answer.headers.get_all("WWW-Authenticate"))
                self.assertEqual((answer.status, said.get("error"), said["scope"]), (status, error, scope))
                metadata = web.request("GET", said["resource_metadata"]).json()
                self.assertEqual((metadata["resource"], metadata["authorization_servers"]), (self.url, [ISSUER]))

    def test_a_token_in_the_address_is_no_token(self):
        message = mcp.request("tools/list")
        self.assertEqual(web.request("POST", f"{self.url}?access_token={token()}", body=message, headers=mcp.headers(message)).status, 401)

    def test_a_request_that_breaks_the_protocol_is_refused_before_the_token_is_looked_at(self):
        read = mcp.request("tools/call", {"name": "read", "arguments": {}})
        cases = ((self.post({**read, "params": {**read["params"], "name": "write"}}, mcp.headers(read), token()), 400, mcp.HEADER_MISMATCH),
                 (self.call("delete", token()), 400, mcp.INVALID_PARAMS), (self.post(mcp.request("ping"), bearer=token()), 404, mcp.METHOD_NOT_FOUND),
                 (self.post([], {}), 400, mcp.INVALID_REQUEST))
        for answer, status, code in cases:
            with self.subTest(code=code):
                self.assertEqual((answer.status, answer.json()["error"]["code"]), (status, code))
        self.assertEqual(self.tool.log, [])

    def test_the_list_and_the_discovery_need_a_token_and_may_not_be_kept(self):
        for method, field in (("tools/list", "tools"), ("prompts/list", "prompts"), ("resources/list", "resources"), ("server/discover", "supportedVersions")):
            self.assertEqual(self.post(mcp.request(method)).status, 401)
            result = self.post(mcp.request(method), bearer=token(scope=None)).json()["result"]
            self.assertEqual((bool(result[field]), result["cacheScope"], result["ttlMs"]), (True, "private", 0))

    def result(self, method, bearer=None, tasks=False, **params):
        answer = self.post(mcp.request(method, params, tasks=tasks), bearer=bearer or token()).json()
        return answer.get("result") or answer["error"]["message"]

    def test_there_is_a_prompt_for_readers_and_one_for_writers(self):
        self.assertEqual([prompt["name"] for prompt in self.result("prompts/list")["prompts"]], ["summary", "correction"])
        self.assertIn("summary", self.result("prompts/get", name="summary")["messages"][0]["content"]["text"])
        self.assertEqual(self.result("prompts/get", name="correction"), "needs records.write, has records.read")
        self.assertIn("messages", self.result("prompts/get", token(scope="records.write"), name="correction"))
        self.assertEqual(self.result("prompts/get", name="other"), "unknown prompt: other")

    def test_there_is_a_resource_for_readers_and_one_for_writers(self):
        self.assertEqual([resource["uri"] for resource in self.result("resources/list")["resources"]], ["records://today", "records://drafts"])
        for uri, scope in (("records://today", "records.read"), ("records://drafts", "records.write")):
            self.assertEqual(self.result("resources/read", token(scope=scope), uri=uri)["contents"][0]["uri"], uri)
        self.assertEqual(self.result("resources/read", uri="records://drafts"), "needs records.write, has records.read")
        self.assertEqual(self.result("resources/read", uri="file:///etc/passwd"), "unknown resource: file:///etc/passwd")

    def test_a_call_goes_on_as_a_task_only_for_a_client_that_knows_tasks(self):
        self.assertEqual(self.result("tools/call", name="read")["resultType"], "complete")
        task = self.result("tools/call", tasks=True, name="read")
        self.assertEqual((task["resultType"], task["status"]), ("task", "working"))
        self.tool.clock.sleep(2)
        got = self.result("tasks/get", taskId=task["taskId"])
        self.assertEqual((got["resultType"], got["status"], got["result"]["structuredContent"]["entry"]["subject"]), ("complete", "completed", "alice"))
        self.assertEqual(self.result("tools/call", tasks=True, name="write"), "needs records.write, has records.read")

    def test_a_task_is_that_of_the_user_and_the_client_who_started_it(self):
        name = self.result("tools/call", token(azp="planner"), tasks=True, name="read")["taskId"]
        for other in (token(azp="planner", sub="bob"), token(azp="outsider")):
            for method in ("tasks/get", "tasks/cancel"):
                self.assertEqual(self.result(method, other, taskId=name), f"unknown task: {name}")
        self.assertEqual(self.result("tasks/cancel", token(azp="planner", jti="next"), taskId=name), {"resultType": "complete"})
        self.assertEqual(self.result("tasks/get", token(azp="planner"), taskId=name)["status"], "cancelled")
        self.assertEqual(self.post(mcp.request("tasks/get", {"taskId": name})).status, 401)

    def test_a_server_that_is_told_nothing_cannot_tell_whose_task_it_is(self):
        self.start(trusting=True)
        ask = lambda method, tasks=False, **params: self.post(mcp.request(method, params, tasks=tasks)).json()["result"]
        self.assertEqual(ask("tasks/get", taskId=ask("tools/call", True, name="read")["taskId"])["status"], "working")

    def test_a_page_of_another_site_cannot_call_whatever_token_it_has(self):
        self.assertEqual(self.call("read", token(), Origin="http://evil.invalid").status, 403)
        self.assertEqual(self.call("read", token(), Origin=self.tool.base_url).status, 200)
        self.assertEqual(len(self.tool.log), 1)

    def test_only_a_post_reaches_the_endpoint(self):
        self.assertEqual([web.request(method, self.url).status for method in ("GET", "DELETE")], [405, 405])
        self.assertEqual(web.request("GET", f"{self.tool.base_url}/healthz").status, 200)

    def test_a_trusting_tool_takes_a_call_without_a_token(self):
        self.start(trusting=True)
        self.assertEqual(self.call("write").status, 200)
        self.assertIsNone(self.tool.log[0]["subject"])


class StreamTests(ServerCase):
    def listen(self, bearer, **notifications):
        message = mcp.request("subscriptions/listen", {"notifications": notifications}, 9)
        opened = urllib.request.urlopen(urllib.request.Request(self.url, json.dumps(message).encode(), {
            **mcp.headers(message), "Authorization": f"Bearer {bearer}", "Content-Type": "application/json"}), timeout=5)
        self.addCleanup(opened.close)
        return mcp.events(opened)

    def test_a_stream_ends_when_its_token_no_longer_stands(self):
        bearer = token()
        stream = self.listen(bearer, toolsListChanged=True, promptsListChanged=True)
        first = next(stream)
        self.assertEqual((first["method"], first["params"]["notifications"]), ("notifications/subscriptions/acknowledged", {"toolsListChanged": True}))
        self.assertEqual({next(stream)["method"] for _ in range(3)}, {"notifications/tools/list_changed"})
        self.revoked.add(bearer)
        rest = list(stream)
        self.assertEqual((rest[-1]["id"], rest[-1]["result"]["_meta"]), (9, {mcp.SUBSCRIPTION: 9}))
        self.assertEqual(len(self.tool.log), 1)

    def test_a_resource_is_watched_by_whoever_may_read_it(self):
        for scope, uri in (("records.read", "records://today"), ("records.write", "records://drafts")):
            stream = self.listen(token(scope=scope), resourceSubscriptions=[uri])
            self.assertEqual(next(stream)["params"]["notifications"], {"resourceSubscriptions": [uri]})
            change = next(stream)
            self.assertEqual((change["method"], change["params"]["uri"]), ("notifications/resources/updated", uri))
        for uris, status in ((["records://drafts"], 403), (["records://drafts", "records://today"], 403), (["records://today", "records://other"], 400)):
            with self.subTest(uris=uris):
                self.assertEqual(self.post(mcp.request("subscriptions/listen", {"notifications": {"resourceSubscriptions": uris}}), bearer=token()).status, status)

    def test_what_was_not_asked_for_is_not_sent(self):
        bearer = token()
        stream = self.listen(bearer)
        self.assertEqual(next(stream)["params"]["notifications"], {})
        self.revoked.add(bearer)
        self.assertEqual(["result" in message for message in stream], [True])
