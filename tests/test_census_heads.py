"""Offline contracts for bounded public head batching; no provider or repository code runs."""
import copy
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

_spec = importlib.util.spec_from_file_location("census_heads_under_test", Path(__file__).resolve().parents[1] / "tools/source_census.py")
census = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(census)


def node(name="org/one"):
    return {"nameWithOwner": name, "isPrivate": False, "isEmpty": False,
            "defaultBranchRef": {"name": "main", "target": {"oid": "a" * 40}}}


def page(nodes=None, total=1, more=False, cursor="terminal-cursor"):
    return {"data": {"organization": {"login": "org", "repositories": {
        "totalCount": total, "nodes": [node()] if nodes is None else nodes,
        "pageInfo": {"hasNextPage": more, "endCursor": cursor}}}}}


def connection(p):
    return p["data"]["organization"]["repositories"]


class PageContracts(unittest.TestCase):
    def test_terminal_cursor_is_valid_and_input_is_unchanged(self):
        value = page()
        before = copy.deepcopy(value)
        out = census.parse_public_head_page(value, "org")
        self.assertEqual(out["rows"], [{"full_name": "org/one", "branch": "main", "revision": "a" * 40}])
        self.assertFalse(out["has_next"])
        self.assertEqual(out["cursor"], "terminal-cursor")
        self.assertEqual(value, before)

    def test_empty_repository_is_retained_without_an_invented_revision(self):
        row = node()
        row.update(isEmpty=True, defaultBranchRef=None)
        out = census.parse_public_head_page(page([row]), "org")
        self.assertIsNone(out["rows"][0]["revision"])
        self.assertIsNone(out["rows"][0]["branch"])

    def test_empty_organization_page_has_no_cursor(self):
        out = census.parse_public_head_page(page([], total=0, cursor=None), "org")
        self.assertEqual(out["rows"], [])

    def test_partial_errors_and_malformed_envelopes_are_rejected(self):
        for value in [None, [], {}, {"errors": [{"message": "partial"}], **page()},
                      {"errors": "bad", **page()}, {"data": None},
                      {"data": {"organization": None}}]:
            with self.subTest(value=value), self.assertRaises(census.CensusError):
                census.parse_public_head_page(value, "org")

    def test_counts_and_page_sizes_have_strict_types(self):
        for total in [True, -1, 1.0, "1", None]:
            p = page(total=total)
            with self.subTest(total=total), self.assertRaises(census.CensusError):
                census.parse_public_head_page(p, "org")
        for nodes in [None, {}, [node("org/r" + str(i)) for i in range(101)]]:
            p = page()
            connection(p)["nodes"] = nodes
            with self.subTest(nodes_type=type(nodes)), self.assertRaises(census.CensusError):
                census.parse_public_head_page(p, "org")

    def test_private_wrong_org_and_duplicate_names_are_rejected(self):
        private = node()
        private["isPrivate"] = True
        for nodes in [[private], [node("elsewhere/one")],
                      [node(), node("Org/ONE")], [node("org/../two")]]:
            p = page(nodes, total=len(nodes))
            with self.subTest(nodes=nodes), self.assertRaises(census.CensusError):
                census.parse_public_head_page(p, "org")

    def test_visibility_and_empty_flags_are_not_coerced(self):
        for field in ["isPrivate", "isEmpty"]:
            for invalid in [0, 1, "false", None]:
                row = node()
                row[field] = invalid
                with self.subTest(field=field, invalid=invalid), self.assertRaises(census.CensusError):
                    census.parse_public_head_page(page([row]), "org")

    def test_default_ref_and_sha_must_be_exact(self):
        for invalid in [None, {}, {"name": "main", "target": None},
                        {"name": "bad\nref", "target": {"oid": "a" * 40}}]:
            row = node()
            row["defaultBranchRef"] = invalid
            with self.subTest(ref=invalid), self.assertRaises(census.CensusError):
                census.parse_public_head_page(page([row]), "org")
        for invalid in ["a" * 39, "A" * 40, 123, None, "a" * 41]:
            row = node()
            row["defaultBranchRef"]["target"]["oid"] = invalid
            with self.subTest(sha=invalid), self.assertRaises(census.CensusError):
                census.parse_public_head_page(page([row]), "org")

    def test_pagination_types_and_nonempty_next_page_are_required(self):
        for more, cursor in [(True, None), (True, ""), (1, "cursor"), (False, 1)]:
            with self.subTest(more=more, cursor=cursor), self.assertRaises(census.CensusError):
                census.parse_public_head_page(page(more=more, cursor=cursor), "org")
        with self.assertRaises(census.CensusError):
            census.parse_public_head_page(page([], total=1, more=True, cursor="x"), "org")


class BatchContracts(unittest.TestCase):
    def test_complete_two_page_inventory_uses_exact_cursors(self):
        pages = [page(total=2, more=True, cursor="first"),
                 page([node("org/two")], total=2, cursor="last")]
        with patch.object(census, "public_head_request", side_effect=pages) as request:
            result = census.public_heads("org", "fake-read-credential")
        self.assertEqual(set(result), {"org/one", "org/two"})
        self.assertEqual(request.call_args_list[1].args, ("org", "first", "fake-read-credential"))

    def test_changed_total_duplicate_cursor_and_missing_rows_fail_closed(self):
        scenarios = [
            [page(total=2, more=True, cursor="x"), page([node("org/two")], total=3)],
            [page(total=2, more=True, cursor="x"), page([node()], total=2)],
            [page(total=3, more=True, cursor="x"), page([node("org/two")], total=3, more=True, cursor="x")],
            [page(total=3, more=True, cursor="x"), page([node("org/two")], total=3)],
        ]
        for pages in scenarios:
            with self.subTest(pages=pages), patch.object(census, "public_head_request", side_effect=pages), self.assertRaises(census.CensusError):
                census.public_heads("org", "fake-read-credential")

    def test_page_count_is_bounded(self):
        pages = [page([node("org/r" + str(i))], total=30, more=True, cursor=str(i)) for i in range(20)]
        with patch.object(census, "public_head_request", side_effect=pages) as request, self.assertRaises(census.CensusError):
            census.public_heads("org", "fake-read-credential")
        self.assertEqual(request.call_count, 20)

    def test_rest_inventory_and_default_branch_must_match(self):
        heads = {"org/one": {"full_name": "org/one", "branch": "main", "revision": "a" * 40}}
        census.require_public_heads([{"full_name": "org/one", "default_branch": "main"}], heads)
        for repos in [[{"full_name": "org/one", "default_branch": "other"}],
                      [{"full_name": "org/missing", "default_branch": "main"}]]:
            with self.subTest(repos=repos), self.assertRaises(census.CensusError):
                census.require_public_heads(repos, heads)

    def test_rest_budget_floor_for_the_observed_352_public_repositories(self):
        for remaining, admitted in [(735, False), (736, True)]:
            fixture = {"resources": {"core": {"remaining": remaining, "limit": 1000, "reset": 500}}}
            with patch.object(census, "api", return_value=fixture):
                if admitted:
                    receipt = census.require_rest_budget("fake-read-credential", 352, True)
                    self.assertEqual(receipt["minimum_request_floor"], 736)
                else:
                    with self.assertRaisesRegex(census.CensusError, "REST_BUDGET_INSUFFICIENT"):
                        census.require_rest_budget("fake-read-credential", 352, True)

    def test_boolean_or_missing_quota_is_not_evidence(self):
        for remaining in [True, None, -1]:
            fixture = {"resources": {"core": {"remaining": remaining, "limit": 1000, "reset": 500}}}
            with patch.object(census, "api", return_value=fixture), self.assertRaises(census.CensusError):
                census.require_rest_budget(None, 1, False)

    def test_low_quota_stops_before_any_source_download(self):
        repos = [{"id": 1, "full_name": "org/one", "default_branch": "main", "archived": False}]
        heads = {"org/one": {"full_name": "org/one", "branch": "main", "revision": "a" * 40}}
        quota = {"resources": {"core": {"remaining": 33, "limit": 1000, "reset": 500}}}
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "out"
            argv = ["source_census.py", "--org", "org", "--output", str(output),
                    "--batch-public-heads", "--with-ci", "--max-repos", "512"]
            with (patch.object(census.sys, "argv", argv), patch.object(census, "inventory", return_value=repos),
                  patch.object(census, "public_heads", return_value=heads),
                  patch.object(census, "api", return_value=quota),
                  patch.object(census, "audit_repo") as audit,
                  patch.object(census.sys, "stderr", io.StringIO())):
                result = census.main()
            audit.assert_not_called()
            receipt = json.loads((output / "census.json").read_text())
            self.assertEqual(result, 2)
            self.assertFalse(receipt["complete"])
            self.assertEqual(receipt["fatal_code"], "REST_BUDGET_INSUFFICIENT")
            self.assertEqual(receipt["repository_count"], 0)


class TransportContracts(unittest.TestCase):
    def test_only_fixed_read_query_reaches_github_and_no_redirect_handler_is_used(self):
        class Response:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self, cap): return json.dumps(page()).encode()
        class Opener:
            def open(self, request, timeout):
                self.request, self.timeout = request, timeout
                return Response()
        opener = Opener()
        with patch.object(census.urllib.request, "build_opener", return_value=opener) as build:
            result = census.public_head_request("org", None, "fake-read-credential")
        self.assertEqual(opener.request.full_url, "https://api.github.com/graphql")
        self.assertEqual(opener.request.get_method(), "POST")
        body = json.loads(opener.request.data)
        self.assertTrue(body["query"].lstrip().startswith("query "))
        self.assertIn("privacy: PUBLIC", body["query"])
        self.assertEqual(body["variables"], {"org": "org", "after": None})
        self.assertEqual(opener.timeout, 40)
        self.assertIsInstance(build.call_args.args[0], census.NoRedirect)
        self.assertEqual(result, page())

    def test_invalid_scope_or_missing_credential_never_dispatches(self):
        for org, credential in [("org/else", "fake"), ("org", None)]:
            with self.subTest(org=org), patch.object(census.urllib.request, "build_opener") as build, self.assertRaises(census.CensusError):
                census.public_head_request(org, None, credential)
            build.assert_not_called()
