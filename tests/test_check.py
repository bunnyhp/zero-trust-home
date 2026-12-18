import pathlib
import socket
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import check  # noqa: E402

POLICY = (ROOT / "tailscale-policy.hujson").read_text(encoding="utf-8")


class Check(unittest.TestCase):
    def test_reads_the_policy(self):
        self.assertEqual(check.allowed(POLICY, "autogroup:member", "tag:web"), {22, 443})
        self.assertEqual(check.allowed(POLICY, "tag:web", "tag:db"), {5432})
        self.assertEqual(check.allowed(POLICY, "tag:trap", "tag:logs"), {6514})
        self.assertEqual(check.allowed(POLICY, "tag:trap", "tag:db"), set())
        self.assertEqual(check.allowed(POLICY, "tag:db", "tag:web"), set())

    def test_comment_signs_inside_text_stay(self):
        self.assertEqual(check.allowed('{"x": "http://a,]", "acls": [{"src": ["a"], "dst": ["b:1,2"],}, ], // end\n}', "a", "b"), {1, 2})

    def test_finds_an_open_door(self):
        with socket.create_server(("127.0.0.1", 0)) as s, socket.create_server(("127.0.0.1", 0)) as t:
            port, shut = s.getsockname()[1], t.getsockname()[1]
            t.close()
            self.assertEqual(check.open_doors("127.0.0.1", {port, shut}, 1), {port})


if __name__ == "__main__":
    unittest.main()
