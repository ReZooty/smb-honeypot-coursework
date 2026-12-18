import unittest
from behavior import Activity, classify


class Behavior(unittest.TestCase):
    def test_expiry(self):
        a = Activity()
        for t in (0, 1, 2, 3, 10):
            self.assertIsNone(a.observe("a","connected",now=t))
        self.assertEqual(a.observe("a","connected",now=10.1),"frequent_connections")

    def test_separate_sources(self):
        a = Activity()
        for ip in ("a","b"):
            for _ in range(4):
                self.assertIsNone(a.observe(ip,"connected"))

    def test_distinct(self):
        a = Activity()
        for folder in ("Public","Public","Archive"):
            self.assertIsNone(a.observe("a","tree",folder,0))
        self.assertEqual(a.observe("a","tree","Projects",1),"multiple_shares")
        self.assertIsNone(a.observe("a","tree","Public",10))

    def test_severity(self):
        for act,level in (("read_file","INFO"),("write_denied","MEDIUM"),
                          ("rename_denied","HIGH"),("delete_denied","HIGH")):
            self.assertEqual(classify([act],[],{})["level"],level)
        self.assertEqual(classify(["delete_denied"],["multiple_shares"],{})["level"],"HIGH")

