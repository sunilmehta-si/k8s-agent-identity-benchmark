import json
import unittest
from datetime import date
from unittest import mock

from agent_identity_bench import versions, web
from agent_identity_bench.versions import COMPONENTS, NOT_COMPARED, Release, VersionsError, markdown, pinned_version, read_pins
from tests.test_cli import aib

TODAY = date(2026, 12, 22)


def answering(routes):
    def request(method, url, **_options):
        for part, document in routes.items():
            if part in url:
                return web.Response(200, {}, json.dumps(document).encode(), url)
        return web.Response(404, {}, b"{}", url)
    return mock.patch.object(web, "request", side_effect=request)


def release(tag, day, **more):
    return {"tag_name": tag, "published_at": f"{day}T08:00:00Z", **more}


class PinTests(unittest.TestCase):
    def test_every_pin_is_compared_or_says_why_not(self):
        self.assertEqual(set(read_pins()), set(COMPONENTS) | set(NOT_COMPARED))
        self.assertFalse(set(COMPONENTS) & set(NOT_COMPARED))

    def test_a_pin_is_compared_by_the_release_in_it(self):
        digest = "@sha256:" + "0" * 64
        self.assertEqual(pinned_version("v0.33.0"), (0, 33, 0))
        self.assertEqual(pinned_version("quay.io/keycloak/keycloak:26.8.4" + digest), (26, 8, 4))
        for bad in ("ghcr.io/x/y" + digest, "x:latest", "x:1.2.3-rc.1", "localhost:5000/x"):
            with self.subTest(pin=bad), self.assertRaises(VersionsError):
                pinned_version(bad)


class ReportTests(unittest.TestCase):
    def test_only_published_plain_releases_count(self):
        listing = [release("v2.0.0", "2026-12-20", draft=True), release("v1.9.0-alpha.1", "2026-12-20"),
                   release("v1.8.9", "2026-12-20", prerelease=True), release("v1.8.1", "2026-12-01")]
        with answering({"/releases?per_page=50": listing}):
            self.assertEqual(versions.stable_releases("o/r"), [Release((1, 8, 1), date(2026, 12, 1))])

    def test_an_older_release_can_be_ready_while_the_newest_is_not(self):
        releases = [Release((1, 17, 0), date(2026, 12, 21)), Release((1, 16, 1), date(2026, 12, 8)), Release((1, 15, 0), date(2026, 9, 1))]
        pins = {**dict.fromkeys(COMPONENTS, "v1.16.0")}
        rows = versions.report(pins, lambda _repo: releases)
        self.assertEqual([str(r) for r in rows[0].newer], ["1.17.0", "1.16.1"])
        text = markdown(rows, True, TODAY)
        self.assertIn("| 1.16.0 | 1.17.0, 2026-12-21 | **1.16.1** now |", text)
        self.assertIn("| 1.16.1 from 2026-12-22 |", markdown(rows, True, date(2026, 12, 21)))

    def test_a_current_pin_and_the_node_image_are_reported(self):
        rows = versions.report(dict.fromkeys(COMPONENTS, "v1.0.0"), lambda _repo: [Release((1, 0, 0), TODAY)])
        self.assertIn("0 of 6 have a newer release", markdown(rows, True, TODAY))
        self.assertIn("**not listed", markdown(rows, False, TODAY))

    def test_the_command_reads_github_and_fails_on_a_node_image_from_another_release(self):
        image = read_pins()["KIND_NODE_IMAGE"]
        routes = {"/releases/tags/": {"body": f"* `{image}`"}, "/releases?per_page=50": [release("v99.0.0", "2026-01-01")]}
        with answering(routes):
            code, out, _ = aib("versions")
        self.assertEqual(code, 0)
        self.assertIn("**99.0.0** now", out)
        with answering({**routes, "/releases/tags/": {"body": image[:-1]}}):
            self.assertEqual(aib("versions")[0], 1)
        with answering({}):
            code, _, err = aib("versions")
        self.assertEqual((code, err.count("\n")), (2, 1))
