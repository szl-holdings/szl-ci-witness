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
        self.assertEqual(pp.sha256_hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")


class PassportRegressionTests(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(pp.verify_passport(mk(), NOW)["verdict"], pp.PASS)

    def test_expired(self):
        self.assertEqual(pp.verify_passport(mk(), NOW + 100)["verdict"], pp.HELD)

    def test_future(self):
        self.assertEqual(pp.verify_passport(mk(), NOW - 1)["verdict"], pp.HELD)

    def test_tampered_expiry(self):
        p = mk()
        p.expires_at = NOW - 1
        self.assertEqual(pp.verify_passport(p, NOW)["verdict"], pp.FAIL)

    def test_malformed_type(self):
        p = mk()
        p.expires_at = "invalid"
        self.assertEqual(pp.verify_passport(p, NOW)["verdict"], pp.FAIL)

    def test_bad_json_shape(self):
        with self.assertRaises(ValueError):
            pp.Passport.from_json("[]")

    def test_missing_subject(self):
        with self.assertRaises(ValueError):
            pp.issue_passport("eval_receipt", ["eval:report"], [], "", "tester", NOW, NOW + 1)

    def test_missing_availability(self):
        self.assertEqual(pp.verify_passport(mk(), NOW, False)["verdict"], pp.HELD)
        self.assertEqual(pp.verify_passport(mk(), NOW, None)["verdict"], pp.UNKNOWN)

    def test_compose_same_subject(self):
        self.assertEqual(pp.compose(mk(), mk(), NOW)["verdict"], pp.PASS)

    def test_compose_mismatched_subject(self):
        other = pp.issue_passport("eval_receipt", ["eval:report"], [], pp.sha256_hex("other"), "tester", NOW, NOW + 100)
        self.assertEqual(pp.compose(mk(), other, NOW)["verdict"], pp.HELD)

    def test_compose_nonoverlap(self):
        other = pp.issue_passport("eval_receipt", ["eval:report"], [], SUBJ, "tester", NOW + 200, NOW + 300)
        self.assertEqual(pp.compose(mk(), other, NOW)["verdict"], pp.HELD)

    def test_no_scope_escalation(self):
        self.assertEqual(pp.compose(mk(), mk("deploy", ("deploy:prod",)), NOW)["verdict"], pp.HELD)

    def test_nonclaims_union(self):
        a = mk()
        b = pp.issue_passport("eval_receipt", ["eval:report"], ["not:latency"], SUBJ, "tester", NOW, NOW + 100)
        r = pp.compose(a, b, NOW)
        self.assertEqual(r["verdict"], pp.PASS)
        self.assertIn("not:latency", r["passport"]["non_claims"])
