[Reading 21 lines from start (total: 21 lines, 0 remaining)]

import time
import unittest

from szl_ci_witness import passports as pp

NOW = 1_800_000_000
SUBJ = pp.sha256_hex("subject-bytes")


def mk(kind="eval_receipt", scope=("eval:report",), exp=NOW + 100):
    return pp.issue_passport(kind, list(scope), [], SUBJ, "tester", NOW, exp)


class CanonTests(unittest.TestCase):
    def test_canonical_vector_sorted_and_compact(self):
        self.assertEqual(pp.canonical_json({"b": 1, "a": [2, {"d": 4, "c": 3}]}),
                         '{"a":[2,{"c":3,"d":4}],"b":1}')

    def test_sha256_vector(self):
        self.assertEqual(pp.sha256_hex("abc"),
                         
[executed on device: betterwithage (0db48ea2-42bb-4903-be97-0244dd293851)]