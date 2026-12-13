import unittest
from unittest.mock import Mock

from infra.build import digest
from tools.operator import review


class ReviewTest(unittest.TestCase):
    def setUp(self):
        self.client = Mock()
        self.out = {"Live": "demo:live", "Baseline": "1", "Scrubber": "demo"}
        self.live = {
            "AliasArn": "demo:live",
            "RevisionId": "first",
            "FunctionVersion": "1",
        }
        self.client.get_alias.return_value = self.live
        self.config = {
            "CodeSha256": digest(),
            "Role": "scrubber",
            "Runtime": "python3.12",
            "Handler": "index.handler",
        }
        self.client.get_function_configuration.side_effect = (
            lambda FunctionName, Qualifier: {**self.config, "Version": Qualifier}
        )
        self.pages = [
            {"Versions": [{"Version": "$LATEST", "CodeSha256": digest()}]},
            {"Versions": [{"Version": "2", "CodeSha256": digest()}]},
        ]
        self.client.get_paginator.return_value.paginate.return_value = self.pages

    def test_independent_review(self):
        doc = review(self.client, self.out, "promote")
        self.assertEqual(doc["target"], "2")
        self.assertEqual(review(self.client, self.out, "promote", doc), doc)
        self.live["RevisionId"] = "second"
        with self.assertRaisesRegex(RuntimeError, "proposal differs"):
            review(self.client, self.out, "promote", doc)

    def test_ambiguous_version(self):
        self.pages.append({"Versions": [{"Version": "3", "CodeSha256": digest()}]})
        with self.assertRaisesRegex(RuntimeError, "exactly one"):
            review(self.client, self.out, "promote")

    def test_changed_package(self):
        self.config["CodeSha256"] = "different"
        with self.assertRaisesRegex(RuntimeError, "unreviewed artifact"):
            review(self.client, self.out, "promote")

    def test_restore(self):
        self.live.update(FunctionVersion="2", Description="previous=1")
        self.assertEqual(review(self.client, self.out, "rollback")["target"], "1")
