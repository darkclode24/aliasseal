import unittest

from tools.review import approved_head


class ReviewTest(unittest.TestCase):
    def setUp(self):
        self.pr = {
            "user": {"id": 1},
            "head": {"sha": "a" * 40},
            "state": "open",
            "base": {"ref": "main"},
            "draft": False,
        }
        self.approval = {
            "user": {"id": 2, "type": "User"},
            "state": "APPROVED",
            "commit_id": "a" * 40,
        }

    def test_commit_bound_approval(self):
        comment = dict(self.approval, state="COMMENTED")
        self.assertEqual(
            approved_head(self.pr, [self.approval, comment], {"2"}), "a" * 40
        )

    def test_reject_untrusted_or_old_reviews(self):
        for change in [
            {"user": {"id": 1, "type": "User"}},
            {"user": {"id": 3, "type": "User"}},
            {"user": {"id": 2, "type": "Bot"}},
            {"commit_id": "b" * 40},
        ]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                approved_head(self.pr, [self.approval | change], {"1", "2"})

    def test_withdrawn_or_blocked_review(self):
        for state in ["DISMISSED", "CHANGES_REQUESTED"]:
            with self.subTest(state=state), self.assertRaises(ValueError):
                approved_head(
                    self.pr, [self.approval, dict(self.approval, state=state)], {"2"}
                )

    def test_draft(self):
        with self.assertRaises(ValueError):
            approved_head(dict(self.pr, draft=True), [self.approval], {"2"})
