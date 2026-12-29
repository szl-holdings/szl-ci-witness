#!/usr/bin/env python3
"""Read-only, exact-revision public source census. Static coverage is not readiness.

Never imports audited code, installs its dependencies, follows repository links,
retrieves LFS objects, initializes submodules, or changes a remote resource.
"""
from __future__ import annotations

import argparse
import ast
import base64
import binascii
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Callable

SHA = re.compile(r"^[0-9a-f]{40}$")
NAME = re.compile(r"^[A-Za-z0-9_.-]+$")
MAX_JSON = 32 * 1024 * 1024
MAX_ARCHIVE = 192 * 1024 * 1024
MAX_EXPANDED = 1024 * 1024 * 1024
MAX_TEXT = 2 * 1024 * 1024
TEXT_EXT = {'.py', '.pyi', '.ts', '.tsx', '.js', '.mjs', '.cjs', '.jsx', '.json', '.toml', '.yaml', '.yml', '.md', '.txt', '.html', '.css', '.sh', '.sql', '.proto', '.lean', '.rs', '.go', '.cu', '.cpp', '.h'}
TECH = {
    'otel': r'opentelemetry|OTEL_EXPORTER',
    'temporal': r'temporalio|@temporalio',
    'vllm': r'\bvllm\b', 'sglang': r'\bsglang\b',
    'llama_cpp': r'llama_cpp|llama-cpp|llama\.cpp',
    'qdrant': r'qdrant', 'pgvector': r'pgvector',
    'docling': r'docling', 'reranker': r'rerank|CrossEncoder',
    'trl': r'\btrl\b|SFTTrainer|DPOTrainer',
    'peft': r'\bpeft\b|LoraConfig', 'mlflow': r'mlflow',
    'webgpu': r'WebGPU|navigator\.gpu|huggingface/kernels',
    'playwright': r'playwright', 'hypothesis': r'hypothesis',
    'openfga': r'openfga', 'postgres': r'psycopg|asyncpg|postgres',
    'otel_collector': r'otelcol|opentelemetry-collector',
    'sbom': r'cyclonedx|syft|spdx|sbom',
}
TECH = {name: re.compile(pattern, re.I) for name, pattern in TECH.items()}
RETAIN = {'a11oy', '.github', 'killinchu', 'szl-forge', 'szl-nemo', 'szl-second-brain', 'szl-serve', 'szl-kernels', 'szl-engine-bench', 'lyte-services', 'vertical-services', 'szl-frontier', 'szl-constellation', 'hatun-mcp', 'szl-ci-witness'}


class CensusError(RuntimeError):
    pass


def utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha40(value: Any) -> str:
    if not isinstance(value, str) or SHA.fullmatch(value) is None:
        raise CensusError('expected exact lowercase Git SHA')
    return value


def safe_path(value: str) -> str:
    p = PurePosixPath(value)
    if not value or p.is_absolute() or any(x in ('..', '.', '') for x in value.split('/')) or '\\' in value or any(ord(c) < 32 for c in value):
        raise CensusError('unsafe repository path')
    return value


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise CensusError('unexpected redirect; credentials were not forwarded')


def fetch(url: str, *, token: str | None = None, cap: int = MAX_JSON) -> bytes:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != 'https' or parsed.hostname not in {'api.github.com', 'codeload.github.com'} or parsed.username or parsed.password or parsed.port not in (None, 443):
        raise CensusError('network destination is not allowlisted')
    headers = {'User-Agent': 'SZL-Source-Census/1', 'Accept': 'application/vnd.github+json'}
    if token:
        if parsed.hostname != 'api.github.com':
            raise CensusError('API credential cannot be sent to archive host')
        headers['Authorization'] = 'Bearer ' + token
    opener = urllib.request.build_opener(NoRedirect())
    for attempt in range(3):
        try:
            with opener.open(urllib.request.Request(url, headers=headers), timeout=40) as response:
                body = response.read(cap + 1)
            if len(body) > cap:
                raise CensusError('response byte budget exceeded')
            return body
        except urllib.error.HTTPError as exc:
            if exc.code not in {429, 500, 502, 503, 504} or attempt == 2:
                raise CensusError(f'HTTP_{exc.code}') from None
            delay = exc.headers.get('Retry-After', '')
            if delay.isdigit() and int(delay) > 30:
                raise CensusError('retry delay exceeds budget') from None
            time.sleep(int(delay) if delay.isdigit() else 2 ** attempt)
        except (urllib.error.URLError, TimeoutError):
            if attempt == 2:
                raise CensusError('transport unavailable') from None
            time.sleep(2 ** attempt)
    raise CensusError('fetch attempts exhausted')


def archive_to_file(url: str, destination: Path, cap: int) -> int:
    """Stream a pinned public archive within an explicit budget; never use auth."""
    parsed = urllib.parse.urlsplit(url)
    if (parsed.scheme != 'https' or parsed.hostname != 'codeload.github.com'
            or parsed.username or parsed.password or parsed.port not in (None, 443)):
        raise CensusError('archive destination is not allowlisted')
    request = urllib.request.Request(url, headers={'User-Agent': 'SZL-Source-Census/1'})
    opener = urllib.request.build_opener(NoRedirect())
    count = 0
    created = False
    try:
        with destination.open('xb') as out:
            created = True
            with opener.open(request, timeout=40) as response:
                declared = response.headers.get('Content-Length')
                if declared and int(declared) > cap:
                    raise CensusError('archive response byte budget exceeded')
                while True:
                    block = response.read(min(1024 * 1024, cap - count + 1))
                    if not block:
                        break
                    count += len(block)
                    if count > cap:
                        raise CensusError('archive response byte budget exceeded')
                    out.write(block)
        return count
    except Exception:
        if created and destination.exists():
            destination.unlink()
        raise


def source_checks(repo: str, revision: str, token: str | None) -> dict:
    """Observe all latest check contexts for this exact revision, never infer readiness."""
    checks = []
    for page in range(1, 11):
        data = api(f'/repos/{repo}/commits/{sha40(revision)}/check-runs?filter=latest&per_page=100&page={page}', token)
        rows = data.get('check_runs')
        if not isinstance(rows, list) or not isinstance(data.get('total_count'), int):
            raise CensusError('malformed check inventory')
        checks.extend(rows)
        if len(checks) >= data['total_count']:
            break
    else:
        raise CensusError('check pagination limit reached')
    return {
        'scope': 'LATEST_CHECK_CONTEXTS_AT_PINNED_COMMIT',
        'observed_at': utc(), 'count': len(checks),
        'counts': dict(Counter(c.get('conclusion') or c.get('status') for c in checks)),
        'checks': [{k: c.get(k) for k in ('id', 'name', 'status', 'conclusion', 'html_url')} for c in checks],
        'required_status_or_review_policy': 'NOT_EVALUATED',
        'runtime_acceptance': 'NOT_CLAIMED',
    }


def api(path: str, token: str | None) -> Any:
    return json.loads(fetch('https://api.github.com' + path, token=token))


def parse_public_head_page(payload, org):
    def fail(message):
        raise CensusError(message)
    if not isinstance(payload, dict) or not isinstance(org, str) or not NAME.fullmatch(org):
        fail('invalid organization or response')
    errors = payload.get('errors')
    if errors is not None and (not isinstance(errors, list) or errors):
        fail('GraphQL errors')
    if set(payload) - {'data', 'errors'}:
        fail('unexpected response fields')
    data = payload.get('data')
    if not isinstance(data, dict) or set(data) != {'organization'}:
        fail('missing data')
    organization = data['organization']
    if not isinstance(organization, dict) or set(organization) != {'login', 'repositories'}:
        fail('invalid organization')
    if not isinstance(organization['login'], str) or organization['login'].casefold() != org.casefold():
        fail('organization mismatch')
    repositories = organization['repositories']
    if not isinstance(repositories, dict) or set(repositories) != {'totalCount', 'nodes', 'pageInfo'}:
        fail('invalid repositories')
    total = repositories['totalCount']
    nodes = repositories['nodes']
    page_info = repositories['pageInfo']
    if type(total) is not int or total < 0 or not isinstance(nodes, list) or len(nodes) > 100:
        fail('invalid repository count or nodes')
    if not isinstance(page_info, dict) or set(page_info) != {'hasNextPage', 'endCursor'}:
        fail('invalid pageInfo')
    has_next = page_info['hasNextPage']
    cursor = page_info['endCursor']
    if type(has_next) is not bool or (cursor is not None and (not isinstance(cursor, str) or not cursor)):
        fail('invalid pagination')
    if (has_next and cursor is None) or (not nodes and (has_next or cursor is not None)) or len(nodes) > total:
        fail('impossible pagination')
    rows = []
    seen = set()
    for node in nodes:
        if not isinstance(node, dict) or set(node) != {'nameWithOwner', 'isPrivate', 'isEmpty', 'defaultBranchRef'}:
            fail('invalid repository node')
        full_name = node['nameWithOwner']
        private = node['isPrivate']
        empty = node['isEmpty']
        ref = node['defaultBranchRef']
        if type(private) is not bool or type(empty) is not bool or private or not isinstance(full_name, str):
            fail('invalid repository visibility or name')
        parts = full_name.split('/')
        if len(parts) != 2 or parts[0].casefold() != org.casefold() or not NAME.fullmatch(parts[0]) or not NAME.fullmatch(parts[1]):
            fail('invalid or other-org repository')
        if full_name.casefold() in seen:
            fail('duplicate repository')
        seen.add(full_name.casefold())
        if empty:
            if ref is not None:
                fail('empty repository has a ref')
            rows.append({'full_name': full_name, 'branch': None, 'revision': None})
            continue
        if not isinstance(ref, dict) or set(ref) != {'name', 'target'}:
            fail('missing default branch')
        branch = ref['name']
        target = ref['target']
        if not isinstance(branch, str) or not branch or any(ord(c) < 32 for c in branch) or not isinstance(target, dict) or set(target) != {'oid'}:
            fail('invalid default branch')
        revision = target['oid']
        if not isinstance(revision, str) or not sha40(revision):
            fail('invalid revision')
        rows.append({'full_name': full_name, 'branch': branch, 'revision': revision})
    return {'rows': rows, 'total': total, 'has_next': has_next, 'cursor': cursor}

PUBLIC_HEAD_QUERY = """
query PublicCensusHeads($org: String!, $after: String) {
  organization(login: $org) {
    login
    repositories(first: 100, after: $after, privacy: PUBLIC,
                 orderBy: {field: NAME, direction: ASC}) {
      totalCount
      pageInfo { hasNextPage endCursor }
      nodes {
        nameWithOwner isPrivate isEmpty
        defaultBranchRef { name target { ... on Commit { oid } } }
      }
    }
  }
}
"""


def public_head_request(org: str, after: str | None, token: str | None) -> Any:
    """Only this fixed public read query is posted; credentials never leave GitHub."""
    if not token:
        raise CensusError('batched public heads require an API credential')
    if not isinstance(org, str) or NAME.fullmatch(org) is None:
        raise CensusError('invalid public-head organization')
    if after is not None and (not isinstance(after, str) or not 1 <= len(after) <= 2048):
        raise CensusError('invalid public-head cursor')
    body = json.dumps({'query': PUBLIC_HEAD_QUERY,
                       'variables': {'org': org, 'after': after}}).encode('utf-8')
    request = urllib.request.Request(
        'https://api.github.com/graphql', data=body,
        headers={'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json',
                 'User-Agent': 'SZL-Source-Census/1',
                 'Accept': 'application/vnd.github+json'})
    opener = urllib.request.build_opener(NoRedirect())
    try:
        with opener.open(request, timeout=40) as response:
            raw = response.read(MAX_JSON + 1)
    except urllib.error.HTTPError as exc:
        raise CensusError(f'PUBLIC_HEAD_HTTP_{exc.code}') from None
    except (urllib.error.URLError, TimeoutError):
        raise CensusError('public-head transport unavailable') from None
    if len(raw) > MAX_JSON:
        raise CensusError('public-head response byte budget exceeded')
    try:
        return json.loads(raw)
    except (ValueError, UnicodeError):
        raise CensusError('public-head response is not JSON') from None


def public_heads(org: str, token: str | None) -> dict[str, dict]:
    """Collect complete, stable-size public pages; never accept partial GraphQL data."""
    result: dict[str, dict] = {}
    canonical: set[str] = set()
    cursors: set[str] = set()
    after = None
    expected_total = None
    for _ in range(20):
        page = parse_public_head_page(public_head_request(org, after, token), org)
        if expected_total is None:
            expected_total = page['total']
        if page['total'] != expected_total:
            raise CensusError('public-head inventory count changed between pages')
        for row in page['rows']:
            name = row['full_name']
            if name.casefold() in canonical:
                raise CensusError('duplicate repository across public-head pages')
            canonical.add(name.casefold())
            result[name] = row
        if not page['has_next']:
            if len(result) != expected_total:
                raise CensusError('public-head pagination is incomplete')
            return result
        cursor = page['cursor']
        if not page['rows'] or cursor in cursors or len(result) >= expected_total:
            raise CensusError('public-head pagination did not advance')
        cursors.add(cursor)
        after = cursor
    raise CensusError('public-head pagination limit reached')


def require_public_heads(repos: list[dict], heads: dict[str, dict]) -> None:
    """Cross-check GraphQL names and branches against the independent REST inventory."""
    if set(heads) != {r['full_name'] for r in repos}:
        raise CensusError('public-head inventory differs from REST inventory')
    for repo in repos:
        row = heads[repo['full_name']]
        if row['revision'] is not None and row['branch'] != repo['default_branch']:
            raise CensusError('public default branch differs between providers')


def require_rest_budget(token: str | None, repo_count: int, with_ci: bool) -> dict:
    """An admission floor, not a promise: fallbacks and extra CI pages still cost requests."""
    data = api('/rate_limit', token)
    core = data.get('resources', {}).get('core', {}) if isinstance(data, dict) else {}
    if any(type(core.get(k)) is not int or core[k] < 0
           for k in ('remaining', 'limit', 'reset')):
        raise CensusError('REST budget observation unavailable')
    minimum = repo_count * (2 if with_ci else 1) + 32
    receipt = {'minimum_request_floor': minimum, 'remaining_before': core['remaining'],
               'limit': core['limit'], 'reset_epoch': core['reset'],
               'additional_pages_and_blob_fallbacks': 'NOT_INCLUDED_IN_FLOOR'}
    if core['remaining'] < minimum:
        raise CensusError(f'REST_BUDGET_INSUFFICIENT: need at least {minimum}, remaining {core["remaining"]}')
    return receipt


def git_blob_bytes(repo: str, blob_sha: str, token: str | None, cap: int = MAX_TEXT) -> bytes:
    """Read canonical Git-object bytes for a small blob and verify its object identity."""
    data = api(f'/repos/{repo}/git/blobs/{sha40(blob_sha)}', token)
    if data.get('sha') != blob_sha or data.get('encoding') != 'base64':
        raise CensusError('malformed canonical blob response')
    size = data.get('size')
    encoded = data.get('content')
    if type(size) is not int or size < 0 or size > cap or not isinstance(encoded, str):
        raise CensusError('canonical blob exceeds fallback boundary')
    try:
        body = base64.b64decode(''.join(encoded.split()), validate=True)
    except (binascii.Error, ValueError):
        raise CensusError('canonical blob is not valid base64') from None
    calculated = hashlib.sha1(b'blob ' + str(len(body)).encode() + b'\0' + body).hexdigest()
    if len(body) != size or calculated != blob_sha:
        raise CensusError('canonical blob identity mismatch')
    return body


def inventory(org: str, token: str | None) -> list[dict]:
    if not NAME.fullmatch(org):
        raise CensusError('invalid organization')
    result = {}
    for page in range(1, 21):
        rows = api(f'/orgs/{org}/repos?type=public&sort=full_name&direction=asc&per_page=100&page={page}', token)
        if not isinstance(rows, list):
            raise CensusError('inventory is not an array')
        for repo in rows:
            if repo.get('private') is not False:
                raise CensusError('private repository refused by public collector')
            if repo.get('owner', {}).get('login', '').lower() != org.lower():
                raise CensusError('repository owner mismatch')
            if repo['id'] in result:
                raise CensusError('inventory changed during pagination; retry snapshot')
            if not NAME.fullmatch(repo['name']):
                raise CensusError('invalid repository name')
            result[repo['id']] = repo
        if len(rows) < 100:
            return sorted(result.values(), key=lambda r: r['full_name'].lower())
    raise CensusError('inventory pagination limit reached')


def inventory_identity(repositories: list[dict]) -> list[tuple[Any, Any, Any, Any]]:
    """Stable semantic inventory fields that must not drift across a census."""
    return [
        (repo.get('id'), repo.get('full_name'), repo.get('default_branch'), repo.get('archived'))
        for repo in repositories
    ]


def tree_entries(repo: str, revision: str, token: str | None) -> list[dict]:
    data = api(f'/repos/{repo}/git/trees/{sha40(revision)}?recursive=1', token)
    if data.get('truncated') is False:
        entries = data['tree']
    else:
        entries, queue, expanded = [], [('', revision)], 0
        while queue:
            prefix, tree_sha = queue.pop()
            expanded += 1
            if expanded > 5000:
                raise CensusError('tree traversal budget exceeded')
            branch = api(f'/repos/{repo}/git/trees/{sha40(tree_sha)}', token)
            if branch.get('truncated') is not False:
                raise CensusError('individual tree is incomplete')
            for node in branch['tree']:
                item = dict(node, path=prefix + node['path'])
                entries.append(item)
                if node['type'] == 'tree':
                    queue.append((item['path'] + '/', item['sha']))
    seen = set()
    for entry in entries:
        path = safe_path(entry['path'])
        if path in seen:
            raise CensusError('duplicate tree entry')
        seen.add(path)
        sha40(entry['sha'])
    return entries


def category(path: str) -> str:
    p = PurePosixPath(path)
    if path.startswith('.github/workflows/'):
        return 'workflow'
    if any(part.lower() in {'tests', 'test', '__tests__', 'fixtures'} for part in p.parts) or p.name.startswith('test_') or '.test.' in p.name or '.spec.' in p.name:
        return 'test'
    if p.suffix.lower() in {'.md', '.rst'} or p.name.lower().startswith(('license', 'notice')):
        return 'documentation'
    if p.name in {'package.json', 'pyproject.toml', 'uv.lock', 'pnpm-lock.yaml', 'Cargo.toml'} or p.name.startswith(('requirements', 'Dockerfile')):
        return 'build'
    if p.suffix in {'.py', '.pyi', '.ts', '.tsx', '.js', '.mjs', '.cjs', '.jsx', '.go', '.rs', '.cpp', '.cu', '.lean'}:
        return 'source'
    return 'data_or_asset'


def inspect_text(path: str, body: bytes) -> dict:
    if body.startswith(b'version https://git-lfs.github.com/spec/v1\n'):
        return {'analysis': 'LFS_POINTER_ONLY'}
    try:
        text = body.decode('utf-8')
    except UnicodeDecodeError:
        return {'analysis': 'BINARY_HASH_ONLY'}
    if '\x00' in text:
        return {'analysis': 'BINARY_HASH_ONLY'}
    result: dict[str, Any] = {'analysis': 'STATIC_TEXT', 'lines': len(text.splitlines()), 'technology_mentions': [k for k, pattern in TECH.items() if pattern.search(text)]}
    result['engineering_markers'] = len(re.findall(r'\b(?:TODO|FIXME|HACK|NotImplementedError)\b', text))
    if path.endswith('.py'):
        try:
            tree = ast.parse(text, filename=path)
            result['python_parse'] = 'PASS_ON_AUDITOR_PYTHON'
            result['python_imports'] = sorted({node.module or '' for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)} | {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names})
        except (SyntaxError, ValueError, RecursionError) as exc:
            result['python_parse'] = 'REVIEW_REQUIRED_NOT_RUNTIME_PROOF'
            result['parse_line'] = getattr(exc, 'lineno', None)
    if category(path) == 'workflow':
        refs = re.findall(r'^\s*(?:-\s*)?uses:\s*[\"\']?([^\s\"\'#]+)', text, re.M)
        result['external_action_refs'] = [r for r in refs if not r.startswith(('./', 'docker://'))]
        result['action_refs_not_commit_pinned'] = [r for r in result['external_action_refs'] if not SHA.fullmatch(r.rsplit('@', 1)[-1])]
        result['has_timeout_literal'] = 'timeout-minutes:' in text
    return result


def scan_archive(archive: Path, entries: list[dict], canonical_loader: Callable[[str], bytes] | None = None) -> tuple[list[dict], list[str]]:
    expected = {e['path']: e for e in entries if e['type'] != 'tree'}
    records = {path: {'path': path, 'mode': e['mode'], 'git_blob': e['sha'], 'bytes_declared': e.get('size'), 'category': category(path), 'analysis': 'METADATA_ONLY', 'content_verified': False} for path, e in expected.items()}
    errors, seen, expanded, root = [], set(), 0, None
    with tarfile.open(archive, 'r:gz') as tar:
        for n, member in enumerate(tar, start=1):
            if n > 150000:
                raise CensusError('archive entry budget exceeded')
            name = member.name.rstrip('/')
            safe_path(name)
            parts = name.split('/', 1)
            if root is None:
                root = parts[0]
            if parts[0] != root:
                raise CensusError('multiple archive roots')
            if member.isdir():
                continue
            if len(parts) != 2:
                raise CensusError('file outside archive root')
            path = safe_path(parts[1])
            if path in seen:
                raise CensusError('duplicate archive member')
            seen.add(path)
            if path not in expected:
                errors.append('archive path not in Git tree: ' + path)
                continue
            record = records[path]
            if member.issym() and expected[path]['mode'] == '120000':
                body = member.linkname.encode('utf-8')
                record.update(analysis='SYMLINK_NOT_FOLLOWED', content_verified=hashlib.sha1(b'blob ' + str(len(body)).encode() + b'\0' + body).hexdigest() == expected[path]['sha'])
                continue
            if not member.isfile() or expected[path]['mode'] not in {'100644', '100755'}:
                errors.append('unsupported archive type: ' + path)
                continue
            if member.size < 0:
                raise CensusError('negative member size')
            expanded += member.size
            if expanded > MAX_EXPANDED:
                raise CensusError('expanded archive byte budget exceeded')
            content = tar.extractfile(member)
            if content is None:
                raise CensusError('missing archive content')
            h256 = hashlib.sha256()
            hgit = hashlib.sha1(b'blob ' + str(member.size).encode() + b'\0')
            small, count = bytearray(), 0
            for block in iter(lambda: content.read(1024 * 1024), b''):
                count += len(block)
                h256.update(block)
                hgit.update(block)
                if member.size <= MAX_TEXT:
                    small.extend(block)
            verified = count == member.size and hgit.hexdigest() == expected[path]['sha']
            record.update(bytes_read=count, sha256=h256.hexdigest(), content_verified=verified)
            analysis_body = bytes(small) if member.size <= MAX_TEXT else None
            if not verified and canonical_loader is not None and expected[path].get('size', MAX_TEXT + 1) <= MAX_TEXT:
                try:
                    canonical = canonical_loader(expected[path]['sha'])
                except Exception as exc:
                    record['canonical_fallback_error'] = type(exc).__name__
                else:
                    canonical_git = hashlib.sha1(b'blob ' + str(len(canonical)).encode() + b'\0' + canonical).hexdigest()
                    if canonical_git == expected[path]['sha']:
                        record.update(
                            archive_export_transformed=True,
                            archive_sha256=h256.hexdigest(),
                            canonical_bytes_read=len(canonical),
                            bytes_read=count + len(canonical),
                            sha256=hashlib.sha256(canonical).hexdigest(),
                            content_verified=True,
                        )
                        verified = True
                        analysis_body = canonical if len(canonical) <= MAX_TEXT else None
                    else:
                        record['canonical_fallback_error'] = 'GitObjectMismatch'
            if not verified:
                errors.append('archive content differs from Git blob: ' + path)
            if analysis_body is not None:
                record.update(inspect_text(path, analysis_body))
            else:
                record.update({'analysis': 'LARGE_FILE_HASH_ONLY'})
    for path, entry in expected.items():
        if entry['type'] == 'commit':
            records[path]['analysis'] = 'SUBMODULE_NOT_INITIALIZED'
        elif path not in seen:
            errors.append('tracked blob absent from archive: ' + path)
        elif not records[path]['content_verified']:
            errors.append('unverified blob: ' + path)
    return sorted(records.values(), key=lambda r: r['path']), sorted(set(errors))


def audit_repo(repo: dict, output: Path, token: str | None, retain: bool, archive_cap: int = MAX_ARCHIVE, with_ci: bool = False, head_snapshot: dict | None = None) -> dict:
    name, full = repo['name'], repo['full_name']
    result = {'repository': full, 'archived': repo['archived'], 'observed_at': utc(), 'status': 'INCOMPLETE'}
    try:
        ref = urllib.parse.quote(repo['default_branch'], safe='')
        revision = (sha40(head_snapshot['revision']) if head_snapshot is not None
                    else sha40(api(f'/repos/{full}/commits/{ref}', token)['sha']))
        result['revision'] = revision
        entries = tree_entries(full, revision, token)
        result['tree_entries'] = len(entries)
        result['tracked_blobs'] = sum(e['type'] == 'blob' for e in entries)
        with tempfile.TemporaryDirectory() as temp:
            archive = Path(temp) / 'source.tar.gz'
            result['archive_bytes'] = archive_to_file(f'https://codeload.github.com/{full}/tar.gz/{revision}', archive, archive_cap)
            records, errors = scan_archive(archive, entries, lambda blob_sha: git_blob_bytes(full, blob_sha, token))
            if retain and name in RETAIN:
                dest = output / 'review-archives'
                dest.mkdir(exist_ok=True)
                shutil.copyfile(archive, dest / f'{name}-{revision}.tar.gz')
        files = output / 'files'
        files.mkdir(exist_ok=True)
        (files / f'{name}.json').write_text(json.dumps(records, sort_keys=True), encoding='utf-8')
        result.update(errors=errors, status='COMPLETE_AT_REVISION' if not errors else 'INCOMPLETE', verified_blobs=sum(r['content_verified'] for r in records), analyzed_text=sum(r['analysis'] == 'STATIC_TEXT' for r in records), categories=dict(Counter(r['category'] for r in records)), bytes_read=sum(r.get('bytes_read', 0) for r in records), coverage_classes=dict(Counter(r['analysis'] for r in records)))
        result['archive_export_transform_fallbacks'] = sum(bool(r.get('archive_export_transformed')) for r in records)
        result['python_parse_candidates'] = [{'path': r['path'], 'line': r.get('parse_line')} for r in records if r.get('python_parse') == 'REVIEW_REQUIRED_NOT_RUNTIME_PROOF']
        result['unpinned_action_references'] = sum(len(r.get('action_refs_not_commit_pinned', [])) for r in records)
        result['technologies_by_category'] = {kind: dict(Counter(t for r in records if r['category'] == kind for t in r.get('technology_mentions', []))) for kind in ('source', 'test', 'workflow', 'build', 'documentation')}
        if with_ci:
            try:
                result['ci'] = source_checks(full, revision, token)
            except Exception as exc:
                result['ci'] = {'scope': 'INCOMPLETE', 'error_type': type(exc).__name__}
        if head_snapshot is None:
            result['tip_after_scan'] = sha40(api(f'/repos/{full}/commits/{ref}', token)['sha'])
            result['tip_moved'] = result['tip_after_scan'] != revision
    except Exception as exc:
        result['error_type'] = type(exc).__name__
        result['status'] = 'INCOMPLETE'
        if isinstance(exc, CensusError):
            result['error'] = str(exc)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--org', default='szl-holdings')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--workers', type=int, default=3, choices=range(1, 5))
    parser.add_argument('--max-repos', type=int, default=200)
    parser.add_argument('--retain-review-archives', action='store_true')
    parser.add_argument('--archive-mib', type=int, default=192, choices=(192, 384, 768))
    parser.add_argument('--with-ci', action='store_true')
    parser.add_argument('--batch-public-heads', action='store_true',
                        help='Read exact public heads in bounded GraphQL batches, with REST inventory cross-checks')
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    token = os.getenv('GH_TOKEN')
    report: dict[str, Any] = {'schema': 'szl.source-census/v1', 'started_at': utc(), 'organization': args.org, 'scope': 'PUBLIC_DEFAULT_BRANCH_SNAPSHOTS_INCLUDING_ARCHIVED', 'manual_file_review': False, 'runtime_certification': False, 'private_repository_coverage': 'NOT_COLLECTED', 'repositories': [], 'auditor_python': sys.version.split()[0], 'collector_source_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), 'archive_cap_bytes': args.archive_mib * 1024 * 1024}
    report['repository_limit'] = args.max_repos
    try:
        repos = inventory(args.org, token)
        report['inventory_count'] = len(repos)
        initial_inventory = inventory_identity(repos)
        if not repos or len(repos) > args.max_repos:
            report['fatal_code'] = 'EMPTY_INVENTORY' if not repos else 'REPOSITORY_LIMIT_EXCEEDED'
            print(f"{report['fatal_code']}: observed {len(repos)}, limit {args.max_repos}",
                  file=sys.stderr)
            raise CensusError('repository count is outside explicit budget')
        heads = None
        report['head_observation'] = 'PER_REPOSITORY_REST'
        if args.batch_public_heads:
            heads = public_heads(args.org, token)
            require_public_heads(repos, heads)
            report['head_observation'] = 'BATCHED_GRAPHQL_PUBLIC_DEFAULT_BRANCHES'
            report['api_budget'] = require_rest_budget(token, len(repos), args.with_ci)
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
            futures = [pool.submit(audit_repo, repo, args.output, token, args.retain_review_archives, args.archive_mib * 1024 * 1024, args.with_ci,
                                   heads[repo['full_name']] if heads is not None else None) for repo in repos]
            for future in concurrent.futures.as_completed(futures):
                row = future.result()
                report['repositories'].append(row)
                print(json.dumps({k: row[k] for k in ('repository', 'revision', 'status', 'tracked_blobs', 'verified_blobs', 'error_type') if k in row}), flush=True)
        report['repositories'].sort(key=lambda r: r['repository'].lower())
        final_inventory = inventory(args.org, token)
        report['inventory_unchanged_at_end'] = initial_inventory == inventory_identity(final_inventory)
        if args.batch_public_heads:
            final_heads = public_heads(args.org, token)
            require_public_heads(final_inventory, final_heads)
            observed = utc()
            for row in report['repositories']:
                tip = final_heads.get(row['repository'], {}).get('revision')
                row['tip_after_scan'] = tip
                row['tip_moved'] = tip != row['revision'] if tip is not None and 'revision' in row else None
                row['tip_observed_at'] = observed
        report['complete'] = report['inventory_unchanged_at_end'] and all(r['status'] == 'COMPLETE_AT_REVISION' for r in report['repositories'])
    except Exception as exc:
        report.update(complete=False, fatal_type=type(exc).__name__)
        if isinstance(exc, CensusError):
            report['fatal_error'] = str(exc)
            if str(exc).startswith('REST_BUDGET_INSUFFICIENT:'):
                report['fatal_code'] = 'REST_BUDGET_INSUFFICIENT'
            print(str(exc), file=sys.stderr)
    report['finished_at'] = utc()
    report['totals'] = {key: sum(r.get(key, 0) for r in report['repositories']) for key in ('tracked_blobs', 'verified_blobs', 'analyzed_text', 'bytes_read', 'unpinned_action_references', 'archive_export_transform_fallbacks')}
    report['repository_count'] = len(report['repositories'])
    (args.output / 'census.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    lines = ['# SZL exact-revision public source census', '',
             'Automated static coverage; not manual review, a vulnerability verdict, a benchmark, or production acceptance.', '',
             f"Complete coverage: {report['complete']}. Repositories processed: {report['repository_count']}.", '']
    if 'fatal_code' in report:
        lines.extend([f"Inventory: {report['inventory_count']}, limit: {report['repository_limit']}, "
                      f"reason: {report['fatal_code']}.", ''])
    lines.extend(['| Repository | State | Verified / tracked blobs | Source files | Tests | Workflows |',
                  '|---|---|---:|---:|---:|---:|'])
    for r in report['repositories']:
        c = r.get('categories', {})
        lines.append(f"| {r['repository']} | {r['status']} | {r.get('verified_blobs', 0)}/{r.get('tracked_blobs', 0)} | {c.get('source', 0)} | {c.get('test', 0)} | {c.get('workflow', 0)} |")
    (args.output / 'SUMMARY.md').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    return 0 if report['complete'] else 2


if __name__ == '__main__':
    raise SystemExit(main())
