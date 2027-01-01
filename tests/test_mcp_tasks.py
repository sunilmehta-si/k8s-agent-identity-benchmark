import unittest

from agent_identity_bench.clock import SimulatedClock
from agent_identity_bench.mcp_tasks import KEPT, Tasks


class TaskTests(unittest.TestCase):
    def setUp(self):
        self.clock = SimulatedClock(1000)
        self.tasks = Tasks(self.clock, takes=2)

    def test_a_task_is_at_work_and_then_has_a_result(self):
        began = self.tasks.start("alice", {"content": []})
        self.assertEqual((began["status"], "result" in began, began["createdAt"]), ("working", False, "1970-01-01T00:16:40Z"))
        self.clock.sleep(1.9)
        self.assertEqual(self.tasks.get(began["taskId"], "alice"), began)
        self.clock.sleep(0.1)
        done = self.tasks.get(began["taskId"], "alice")
        self.assertEqual((done["status"], done["result"], done["lastUpdatedAt"]), ("completed", {"content": []}, "1970-01-01T00:16:42Z"))

    def test_a_task_exists_for_whoever_started_it(self):
        name = self.tasks.start("alice", {})["taskId"]
        self.assertEqual((self.tasks.get(name, "bob"), self.tasks.cancel(name, "bob")), (None, False))
        self.assertEqual(self.tasks.get(name, "alice")["status"], "working")
        self.assertEqual((self.tasks.get("other", "alice"), self.tasks.cancel("other", "alice")), (None, False))

    def test_where_nobody_says_who_they_are_it_is_everybodys(self):
        self.assertIsNotNone(self.tasks.get(self.tasks.start(None, {})["taskId"], None))

    def test_what_is_cancelled_has_no_result_and_what_is_done_stays_done(self):
        early, late = (self.tasks.start("alice", {})["taskId"] for _ in range(2))
        self.assertTrue(self.tasks.cancel(early, "alice"))
        self.clock.sleep(5)
        self.assertTrue(self.tasks.cancel(late, "alice"))
        self.assertEqual([self.tasks.get(name, "alice")["status"] for name in (early, late)], ["cancelled", "completed"])
        self.assertNotIn("result", self.tasks.get(early, "alice"))

    def test_a_task_is_forgotten_in_the_end_and_no_two_have_one_name(self):
        name = self.tasks.start("alice", {})["taskId"]
        self.clock.sleep(KEPT)
        self.assertIsNone(self.tasks.get(name, "alice"))
        others = {self.tasks.start("alice", {})["taskId"] for _ in range(50)}
        self.assertEqual((len(others), len(self.tasks._known)), (50, 50))
