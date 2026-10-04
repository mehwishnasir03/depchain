"""Tests for Geth, Besu, Agave and manual Bitcoin Core release entry.

No test here touches the network: each automated adapter's HTTP client is
redirected to an httpx.MockTransport that replays realistic GitHub payloads,
and Bitcoin Core entry is asserted to make no HTTP call at all.
"""

from types import SimpleNamespace
from urllib.parse import unquote

import httpx
import pytest

from app.adapters import besu, geth, solana_agave
from app.core.config import settings

GETH_REPO = "ethereum/go-ethereum"
GETH_RELEASES_PATH = "/repos/ethereum/go-ethereum/releases"
BESU_REPO = "hyperledger/besu"
BESU_RELEASES_PATH = "/repos/hyperledger/besu/releases"
AGAVE_REPO = "anza-xyz/agave"
AGAVE_RELEASES_PATH = "/repos/anza-xyz/agave/releases"


def _release(
    tag,
    published_at,
    *,
    draft=False,
    prerelease=False,
    target="release/1.13",
    repo=GETH_REPO,
):
    """A GitHub release object, using only documented fields."""
    return {
        "url": f"https://api.github.com/repos/{repo}/releases/{tag}",
        "html_url": f"https://github.com/{repo}/releases/tag/{tag}",
        "tag_name": tag,
        "name": f"Release {tag}",
        "draft": draft,
        "prerelease": prerelease,
        "target_commitish": target,
        "published_at": published_at,
        "created_at": published_at,
    }


def _ref(tag, sha, obj_type="commit", repo=GETH_REPO):
    """A git ref object as returned by /git/refs/tags/{tag}."""
    return {
        "ref": f"refs/tags/{tag}",
        "node_id": "MDM6UmVm",
        "url": f"https://api.github.com/repos/{repo}/git/refs/tags/{tag}",
        "object": {
            "sha": sha,
            "type": obj_type,
            "url": f"https://api.github.com/repos/{repo}/git/commits",
        },
    }


class FakeGitHub:
    """Replays GitHub release/ref payloads and records what was requested."""

    def __init__(
        self, releases_by_page=None, refs=None, annotated_tags=None, repo=GETH_REPO
    ):
        self.releases_by_page = releases_by_page or {}
        self.refs = refs or {}
        self.annotated_tags = annotated_tags or {}
        self.repo = repo
        self.requests = []

    @property
    def releases_path(self) -> str:
        return f"/repos/{self.repo}/releases"

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path

        if path == self.releases_path:
            page = int(request.url.params.get("page", "1"))
            return httpx.Response(200, json=self.releases_by_page.get(page, []))

        marker = "/git/refs/tags/"
        if marker in path:
            tag = unquote(path.split(marker, 1)[1])
            if tag not in self.refs:
                return httpx.Response(404, json={"message": "Not Found"})
            return httpx.Response(200, json=self.refs[tag])

        marker = "/git/tags/"
        if marker in path:
            sha = path.split(marker, 1)[1]
            if sha not in self.annotated_tags:
                return httpx.Response(404, json={"message": "Not Found"})
            return httpx.Response(200, json=self.annotated_tags[sha])

        return httpx.Response(404, json={"message": "Not Found"})

    def paths(self) -> list[str]:
        return [r.url.path for r in self.requests]


@pytest.fixture()
def install_adapter(monkeypatch):
    """Force an automated adapter's HTTP client to use a mock transport.

    The API layer calls discover_releases() without a transport, so the mock is
    bound here rather than passed through.
    """
    real_by_module = {}

    def _install(module, handler):
        mock = httpx.MockTransport(handler)
        real = real_by_module.get(module) or module.build_client
        real_by_module[module] = real
        monkeypatch.setattr(
            module,
            "build_client",
            lambda transport=None: real(transport=mock),
        )
        return mock

    return _install


@pytest.fixture()
def install_github(install_adapter):
    """install_github(handler) pins the Geth adapter's transport."""

    def _install(handler):
        return install_adapter(geth, handler)

    return _install


@pytest.fixture(autouse=True)
def clean_releases():
    from app.db.models import Release
    from app.db.session import SessionLocal

    with SessionLocal() as db:
        db.query(Release).delete()
        db.commit()
    yield
    with SessionLocal() as db:
        db.query(Release).delete()
        db.commit()


SHA_V11315 = "1a2b3c4d5e6f70819293a4b5c6d7e8f901234567"
SHA_V11314 = "2b3c4d5e6f708192a3b4c5d6e7f809102345678"
SHA_V1140 = "3c4d5e6f708192a3b4c5d6e7f8091023456789a"

ONE_PAGE = {
    1: [
        _release("v1.13.15", "2024-05-16T09:00:00Z"),
        _release("v1.13.14", "2024-04-03T09:00:00Z"),
        _release("v1.14.0-beta.1", "2024-06-01T09:00:00Z", prerelease=True),
        _release("v1.14.0-rc.1", "2024-06-20T09:00:00Z", draft=True),
    ]
}
STABLE_REFS = {
    "v1.13.15": _ref("v1.13.15", SHA_V11315),
    "v1.13.14": _ref("v1.13.14", SHA_V11314),
}


def test_discover_stores_stable_releases(client, install_github):
    github = FakeGitHub(releases_by_page=ONE_PAGE, refs=STABLE_REFS)
    install_github(github.handler)

    response = client.post("/clients/geth/releases/discover")

    assert response.status_code == 200
    body = response.json()
    assert body["client_slug"] == "geth"
    assert body["fetched_from_github"] == 2
    assert body["created"] == 2
    assert body["updated"] == 0
    assert body["unchanged"] == 0
    assert body["total_stored"] == 2

    tags = {r["version_tag"] for r in body["releases"]}
    assert tags == {"v1.13.15", "v1.13.14"}


def test_discover_skips_prerelease_and_draft(client, install_github):
    install_github(FakeGitHub(releases_by_page=ONE_PAGE, refs=STABLE_REFS).handler)

    body = client.post("/clients/geth/releases/discover").json()

    tags = [r["version_tag"] for r in body["releases"]]
    assert "v1.14.0-beta.1" not in tags
    assert "v1.14.0-rc.1" not in tags


def test_commit_sha_comes_from_tag_ref_not_target_commitish(client, install_github):
    install_github(FakeGitHub(releases_by_page=ONE_PAGE, refs=STABLE_REFS).handler)

    body = client.post("/clients/geth/releases/discover").json()

    by_tag = {r["version_tag"]: r for r in body["releases"]}
    assert by_tag["v1.13.15"]["commit_sha"] == SHA_V11315
    assert by_tag["v1.13.14"]["commit_sha"] == SHA_V11314
    # target_commitish is a branch name ("release/1.13") and must never leak in.
    assert all(r["commit_sha"] != "release/1.13" for r in body["releases"])


def test_annotated_tag_is_dereferenced_to_a_commit(client, install_github):
    tag_object_sha = "f" * 40
    releases = {1: [_release("v1.13.15", "2024-05-16T09:00:00Z")]}
    github = FakeGitHub(
        releases_by_page=releases,
        refs={"v1.13.15": _ref("v1.13.15", tag_object_sha, obj_type="tag")},
        annotated_tags={tag_object_sha: _ref("v1.13.15", SHA_V1140)},
    )
    install_github(github.handler)

    body = client.post("/clients/geth/releases/discover").json()

    assert body["releases"][0]["commit_sha"] == SHA_V1140
    assert f"/repos/ethereum/go-ethereum/git/tags/{tag_object_sha}" in github.paths()


def test_falls_back_to_target_commitish_only_when_it_is_a_full_sha(
    client, install_github
):
    sha = "a" * 40
    releases = {
        1: [
            _release("v1.13.15", "2024-05-16T09:00:00Z", target=sha),
            _release("v1.13.14", "2024-04-03T09:00:00Z", target="release/1.13"),
        ]
    }
    install_github(FakeGitHub(releases_by_page=releases, refs={}).handler)

    body = client.post("/clients/geth/releases/discover").json()

    by_tag = {r["version_tag"]: r for r in body["releases"]}
    assert by_tag["v1.13.15"]["commit_sha"] == sha
    # Unresolvable tag with a non-SHA target is skipped rather than stored wrong.
    assert "v1.13.14" not in by_tag


def test_released_at_is_stored_from_published_at(client, install_github):
    install_github(FakeGitHub(releases_by_page=ONE_PAGE, refs=STABLE_REFS).handler)

    body = client.post("/clients/geth/releases/discover").json()

    by_tag = {r["version_tag"]: r for r in body["releases"]}
    assert by_tag["v1.13.15"]["released_at"] == "2024-05-16T09:00:00Z"
    assert by_tag["v1.13.15"]["discovered_at"] is not None


def test_discovery_is_idempotent(client, install_github):
    install_github(FakeGitHub(releases_by_page=ONE_PAGE, refs=STABLE_REFS).handler)

    first = client.post("/clients/geth/releases/discover").json()
    second = client.post("/clients/geth/releases/discover").json()

    assert first["created"] == 2
    assert second["created"] == 0
    assert second["updated"] == 0
    assert second["unchanged"] == 2
    assert second["total_stored"] == 2
    assert [r["id"] for r in first["releases"]] == [r["id"] for r in second["releases"]]


def test_exactly_one_latest_known_is_flagged(client, install_github):
    install_github(FakeGitHub(releases_by_page=ONE_PAGE, refs=STABLE_REFS).handler)

    body = client.post("/clients/geth/releases/discover").json()

    flagged = [r["version_tag"] for r in body["releases"] if r["is_latest_known"]]
    assert flagged == ["v1.13.15"]
    assert body["latest_version_tag"] == "v1.13.15"


def test_latest_known_flag_moves_when_a_newer_release_appears(client, install_github):
    install_github(FakeGitHub(releases_by_page=ONE_PAGE, refs=STABLE_REFS).handler)
    client.post("/clients/geth/releases/discover")

    newer_sha = "b" * 40
    updated_releases = {
        1: [
            _release("v1.14.0", "2024-08-01T09:00:00Z"),
            *ONE_PAGE[1],
        ]
    }
    install_github(
        FakeGitHub(
            releases_by_page=updated_releases,
            refs={**STABLE_REFS, "v1.14.0": _ref("v1.14.0", newer_sha)},
        ).handler
    )

    body = client.post("/clients/geth/releases/discover").json()

    flagged = [r["version_tag"] for r in body["releases"] if r["is_latest_known"]]
    assert flagged == ["v1.14.0"]
    assert body["latest_version_tag"] == "v1.14.0"
    assert body["created"] == 1


def test_rate_limit_returns_502_without_crashing(client, install_github):
    def handler(request):
        return httpx.Response(
            403,
            json={"message": "API rate limit exceeded for 203.0.113.1."},
            headers={"x-ratelimit-remaining": "0"},
        )

    install_github(handler)

    response = client.post("/clients/geth/releases/discover")

    assert response.status_code == 502
    assert "rate limit" in response.json()["detail"].lower()
    assert "GITHUB_TOKEN" in response.json()["detail"]


def test_network_error_returns_502(client, install_github):
    def handler(request):
        raise httpx.ConnectError("connection refused")

    install_github(handler)

    response = client.post("/clients/geth/releases/discover")

    assert response.status_code == 502
    assert "github" in response.json()["detail"].lower()


def test_server_error_returns_502(client, install_github):
    install_github(lambda request: httpx.Response(500, json={"message": "boom"}))

    response = client.post("/clients/geth/releases/discover")

    assert response.status_code == 502
    assert "500" in response.json()["detail"]


def test_authorization_header_sent_when_token_configured(client, install_github, monkeypatch):
    monkeypatch.setattr(settings, "GITHUB_TOKEN", "ghp_fake_token")
    github = FakeGitHub(releases_by_page=ONE_PAGE, refs=STABLE_REFS)
    install_github(github.handler)

    client.post("/clients/geth/releases/discover")

    assert all(r.headers.get("authorization") == "Bearer ghp_fake_token" for r in github.requests)


def test_no_authorization_header_when_token_unset(client, install_github, monkeypatch):
    monkeypatch.setattr(settings, "GITHUB_TOKEN", None)
    github = FakeGitHub(releases_by_page=ONE_PAGE, refs=STABLE_REFS)
    install_github(github.handler)

    response = client.post("/clients/geth/releases/discover")

    assert response.status_code == 200
    assert all("authorization" not in r.headers for r in github.requests)


def test_empty_token_is_treated_as_unset(client, install_github, monkeypatch):
    monkeypatch.setattr(settings, "GITHUB_TOKEN", "")
    github = FakeGitHub(releases_by_page=ONE_PAGE, refs=STABLE_REFS)
    install_github(github.handler)

    assert client.post("/clients/geth/releases/discover").status_code == 200
    assert all("authorization" not in r.headers for r in github.requests)


def test_discovery_respects_limit(client, install_github):
    install_github(FakeGitHub(releases_by_page=ONE_PAGE, refs=STABLE_REFS).handler)

    body = client.post("/clients/geth/releases/discover?limit=1").json()

    assert body["fetched_from_github"] == 1
    assert body["created"] == 1
    assert [r["version_tag"] for r in body["releases"]] == ["v1.13.15"]


def test_limit_out_of_range_returns_422(client):
    assert client.post("/clients/geth/releases/discover?limit=0").status_code == 422
    assert client.post("/clients/geth/releases/discover?limit=99999").status_code == 422


def test_unsupported_client_returns_501(client):
    # bitcoin_core has no automated path, so discovery is genuinely unsupported.
    response = client.post("/clients/bitcoin_core/releases/discover")

    assert response.status_code == 501
    assert "not implemented" in response.json()["detail"].lower()


def test_unknown_client_returns_404(client):
    assert client.post("/clients/nope/releases/discover").status_code == 404
    assert client.get("/clients/nope/releases").status_code == 404


def test_list_releases_returns_stored_releases_newest_first(client, install_github):
    install_github(FakeGitHub(releases_by_page=ONE_PAGE, refs=STABLE_REFS).handler)
    client.post("/clients/geth/releases/discover")

    response = client.get("/clients/geth/releases")

    assert response.status_code == 200
    payload = response.json()
    assert [r["version_tag"] for r in payload] == ["v1.13.15", "v1.13.14"]
    assert [r["is_latest_known"] for r in payload] == [True, False]


def test_list_releases_empty_before_discovery(client):
    assert client.get("/clients/geth/releases").json() == []


def test_other_clients_have_no_releases(client):
    assert client.get("/clients/besu/releases").json() == []


# ---------------------------------------------------------------------------
# Besu and Agave: the same proven pattern, per-repo tag shapes
# ---------------------------------------------------------------------------

# 40-character hex SHAs, built by repetition so the length cannot drift.
SHA_A = "a1" * 20
SHA_B = "b2" * 20
SHA_C = "c3" * 20
SHA_TAG_OBJECT = "f0" * 20

# Shapes taken from the live APIs: Besu tags have no "v" prefix and target a
# branch; Agave tags do have one.
BESU = SimpleNamespace(
    slug="besu",
    repo=BESU_REPO,
    module=besu,
    newest_tag="24.9.0",
    older_tag="24.8.1",
    newest_sha=SHA_A,
    older_sha=SHA_B,
    newest_at="2024-09-16T12:00:00Z",
    older_at="2024-08-14T12:00:00Z",
    target="main",
    extra_releases=(),
    extra_refs={},
    skipped_unflagged="24.9.0-RC1",
)

AGAVE = SimpleNamespace(
    slug="agave",
    repo=AGAVE_REPO,
    module=solana_agave,
    newest_tag="v2.3.0",
    older_tag="v2.2.3",
    newest_sha=SHA_A,
    older_sha=SHA_B,
    newest_at="2024-09-25T10:00:00Z",
    older_at="2024-09-11T10:00:00Z",
    target="master",
    extra_releases=(),
    extra_refs={},
    skipped_unflagged="v2.3.0-rc.1",
)

AUTOMATED_CLIENTS = [BESU, AGAVE]


def _page(spec, *, extra=()):
    """One page of realistic releases for a client, newest first."""
    entries = [
        _release(
            spec.newest_tag,
            spec.newest_at,
            target=spec.target,
            repo=spec.repo,
        ),
        _release(
            spec.older_tag,
            spec.older_at,
            target=spec.target,
            repo=spec.repo,
        ),
        # GitHub-flagged pre-release and draft.
        _release(
            f"{spec.newest_tag}-beta.9",
            "2024-10-01T00:00:00Z",
            prerelease=True,
            repo=spec.repo,
        ),
        _release(
            f"{spec.older_tag}-draft",
            "2024-10-02T00:00:00Z",
            draft=True,
            repo=spec.repo,
        ),
    ]
    entries.extend(extra)
    return {1: entries}


def _refs(spec, **overrides):
    mapping = {
        spec.newest_tag: _ref(spec.newest_tag, spec.newest_sha, repo=spec.repo),
        spec.older_tag: _ref(spec.older_tag, spec.older_sha, repo=spec.repo),
    }
    mapping.update(overrides)
    return mapping


@pytest.fixture(params=AUTOMATED_CLIENTS, ids=lambda s: s.slug)
def automated(request):
    return request.param


def _github(spec, **kwargs):
    """A FakeGitHub pre-wired to this client's repository."""
    return FakeGitHub(repo=spec.repo, **kwargs)


def test_automated_client_stores_stable_releases(client, install_adapter, automated):
    spec = automated
    github = _github(spec, releases_by_page=_page(spec), refs=_refs(spec))
    install_adapter(spec.module, github.handler)

    response = client.post(f"/clients/{spec.slug}/releases/discover")

    assert response.status_code == 200
    body = response.json()
    assert body["client_slug"] == spec.slug
    assert body["created"] == 2
    assert body["fetched_from_github"] == 2
    assert body["total_stored"] == 2
    assert {r["version_tag"] for r in body["releases"]} == {
        spec.newest_tag,
        spec.older_tag,
    }


def test_automated_client_skips_prerelease_and_draft(client, install_adapter, automated):
    spec = automated
    github = FakeGitHub(_page(spec), _refs(spec), repo=spec.repo)
    install_adapter(spec.module, github.handler)

    body = client.post(f"/clients/{spec.slug}/releases/discover").json()

    tags = [r["version_tag"] for r in body["releases"]]
    assert f"{spec.newest_tag}-beta.9" not in tags
    assert f"{spec.older_tag}-draft" not in tags


def test_automated_client_skips_unflagged_release_candidates(
    client, install_adapter, automated
):
    """GitHub leaves some RCs with prerelease=false; the tag filter catches them.

    Verified against the live APIs: 1 such tag in Besu (22.7.0-RC1) and 16 in
    Agave (v4.3.0-rc.1, v4.0.0-beta.7, ...).
    """
    spec = automated
    rc = _release(spec.skipped_unflagged, "2024-10-05T00:00:00Z", repo=spec.repo)
    assert rc["prerelease"] is False, "fixture must not rely on the prerelease flag"
    page = _page(spec, extra=[rc])
    refs = _refs(
        spec,
        **{spec.skipped_unflagged: _ref(spec.skipped_unflagged, SHA_C, repo=spec.repo)},
    )
    github = FakeGitHub(page, refs, repo=spec.repo)
    install_adapter(spec.module, github.handler)

    body = client.post(f"/clients/{spec.slug}/releases/discover").json()

    stored = [r["version_tag"] for r in body["releases"]]
    assert spec.skipped_unflagged not in stored
    assert f"/repos/{spec.repo}/git/refs/tags/{spec.skipped_unflagged}" not in github.paths()


def test_besu_keeps_hotfix_builds_but_drops_release_candidates(
    client, install_adapter
):
    """23.10.3-hotfix is a real Besu release; 22.7.0-RC1 is not."""
    page = {
        1: [
            _release("23.10.3-hotfix", "2023-11-20T00:00:00Z", repo=BESU_REPO),
            _release("22.7.0-RC1", "2022-07-08T00:00:00Z", repo=BESU_REPO),
            _release("22.7.0", "2022-07-20T00:00:00Z", repo=BESU_REPO),
        ]
    }
    refs = {
        tag: _ref(tag, SHA_A, repo=BESU_REPO)
        for tag in ("23.10.3-hotfix", "22.7.0-RC1", "22.7.0")
    }
    install_adapter(besu, FakeGitHub(page, refs, repo=BESU_REPO).handler)

    body = client.post("/clients/besu/releases/discover").json()

    assert [r["version_tag"] for r in body["releases"]] == [
        "23.10.3-hotfix",
        "22.7.0",
    ]


def test_automated_client_resolves_sha_from_tag_ref(client, install_adapter, automated):
    spec = automated
    install_adapter(spec.module, FakeGitHub(_page(spec), _refs(spec), repo=spec.repo).handler)

    body = client.post(f"/clients/{spec.slug}/releases/discover").json()

    by_tag = {r["version_tag"]: r for r in body["releases"]}
    assert by_tag[spec.newest_tag]["commit_sha"] == spec.newest_sha
    assert by_tag[spec.older_tag]["commit_sha"] == spec.older_sha
    # target_commitish is a branch name and must never leak into commit_sha.
    assert all(r["commit_sha"] != spec.target for r in body["releases"])


def test_automated_client_dereferences_annotated_tags(client, install_adapter, automated):
    spec = automated
    page = _page(spec)
    refs = _refs(
        spec,
        **{
            spec.newest_tag: _ref(
                spec.newest_tag, SHA_TAG_OBJECT, obj_type="tag", repo=spec.repo
            )
        },
    )
    github = FakeGitHub(
        page,
        refs,
        annotated_tags={SHA_TAG_OBJECT: _ref(spec.newest_tag, SHA_C, repo=spec.repo)},
        repo=spec.repo,
    )
    install_adapter(spec.module, github.handler)

    body = client.post(f"/clients/{spec.slug}/releases/discover").json()

    by_tag = {r["version_tag"]: r for r in body["releases"]}
    assert by_tag[spec.newest_tag]["commit_sha"] == SHA_C
    assert f"/repos/{spec.repo}/git/tags/{SHA_TAG_OBJECT}" in github.paths()


def test_automated_client_discovery_is_idempotent(client, install_adapter, automated):
    spec = automated
    install_adapter(spec.module, FakeGitHub(_page(spec), _refs(spec), repo=spec.repo).handler)

    first = client.post(f"/clients/{spec.slug}/releases/discover").json()
    second = client.post(f"/clients/{spec.slug}/releases/discover").json()

    assert first["created"] == 2
    assert second["created"] == 0
    assert second["updated"] == 0
    assert second["unchanged"] == 2
    assert second["total_stored"] == 2
    assert [r["id"] for r in first["releases"]] == [r["id"] for r in second["releases"]]


def test_automated_client_flags_exactly_one_latest(client, install_adapter, automated):
    spec = automated
    install_adapter(spec.module, FakeGitHub(_page(spec), _refs(spec), repo=spec.repo).handler)

    body = client.post(f"/clients/{spec.slug}/releases/discover").json()

    flagged = [r["version_tag"] for r in body["releases"] if r["is_latest_known"]]
    assert flagged == [spec.newest_tag]
    assert body["latest_version_tag"] == spec.newest_tag


def test_automated_client_stores_published_at(client, install_adapter, automated):
    spec = automated
    install_adapter(spec.module, FakeGitHub(_page(spec), _refs(spec), repo=spec.repo).handler)

    body = client.post(f"/clients/{spec.slug}/releases/discover").json()

    by_tag = {r["version_tag"]: r for r in body["releases"]}
    assert by_tag[spec.newest_tag]["released_at"] == spec.newest_at


def test_automated_client_respects_limit(client, install_adapter, automated):
    spec = automated
    install_adapter(spec.module, FakeGitHub(_page(spec), _refs(spec), repo=spec.repo).handler)

    body = client.post(f"/clients/{spec.slug}/releases/discover?limit=1").json()

    assert body["fetched_from_github"] == 1
    assert body["created"] == 1
    assert [r["version_tag"] for r in body["releases"]] == [spec.newest_tag]


def test_automated_client_rate_limit_returns_502(client, install_adapter, automated):
    spec = automated

    def handler(request):
        return httpx.Response(
            403,
            json={"message": "API rate limit exceeded for 203.0.113.1."},
            headers={"x-ratelimit-remaining": "0"},
        )

    install_adapter(spec.module, handler)

    response = client.post(f"/clients/{spec.slug}/releases/discover")

    assert response.status_code == 502
    assert "rate limit" in response.json()["detail"].lower()
    assert "GITHUB_TOKEN" in response.json()["detail"]


def test_automated_client_network_error_returns_502(client, install_adapter, automated):
    spec = automated

    def handler(request):
        raise httpx.ConnectError("connection refused")

    install_adapter(spec.module, handler)

    response = client.post(f"/clients/{spec.slug}/releases/discover")

    assert response.status_code == 502


def test_automated_client_sends_token_when_configured(
    client, install_adapter, automated, monkeypatch
):
    spec = automated
    monkeypatch.setattr(settings, "GITHUB_TOKEN", "ghp_fake_token")
    github = FakeGitHub(_page(spec), _refs(spec), repo=spec.repo)
    install_adapter(spec.module, github.handler)

    client.post(f"/clients/{spec.slug}/releases/discover")

    assert all(
        r.headers.get("authorization") == "Bearer ghp_fake_token"
        for r in github.requests
    )


def test_automated_client_sends_no_token_when_unset(
    client, install_adapter, automated, monkeypatch
):
    spec = automated
    monkeypatch.setattr(settings, "GITHUB_TOKEN", None)
    github = FakeGitHub(_page(spec), _refs(spec), repo=spec.repo)
    install_adapter(spec.module, github.handler)

    assert client.post(f"/clients/{spec.slug}/releases/discover").status_code == 200
    assert all("authorization" not in r.headers for r in github.requests)


def test_automated_client_rejects_foreign_client_name(client, install_adapter, automated):
    """An adaptor must not be driven with another client's slug."""
    spec = automated
    with pytest.raises(spec.module.DiscoveryError):
        spec.module.discover_releases("geth", transport=httpx.MockTransport(lambda r: httpx.Response(200, json=[])))


def test_adaptor_rejects_limit_below_one(automated):
    spec = automated
    with pytest.raises(spec.module.DiscoveryError):
        spec.module.discover_releases(
            spec.slug,
            limit=0,
            transport=httpx.MockTransport(lambda r: httpx.Response(200, json=[])),
        )


def test_automated_clients_are_isolated_from_each_other(client, install_adapter, automated):
    """Each adaptor must query its own repository, not a shared one."""
    spec = automated
    github = FakeGitHub(_page(spec), _refs(spec), repo=spec.repo)
    install_adapter(spec.module, github.handler)

    client.post(f"/clients/{spec.slug}/releases/discover")

    assert github.releases_path == f"/repos/{spec.repo}/releases"
    assert all(p.startswith(f"/repos/{spec.repo}/") for p in github.paths())


def test_all_automated_clients_return_independent_latest_flags(
    client, install_adapter, automated
):
    """Discovering one client must not disturb another's rows."""
    spec = automated
    other = BESU if spec is AGAVE else AGAVE
    install_adapter(
        other.module,
        FakeGitHub(_page(other), _refs(other), repo=other.repo).handler,
    )
    client.post(f"/clients/{other.slug}/releases/discover")

    install_adapter(spec.module, FakeGitHub(_page(spec), _refs(spec), repo=spec.repo).handler)
    body = client.post(f"/clients/{spec.slug}/releases/discover").json()

    other_rows = client.get(f"/clients/{other.slug}/releases").json()
    assert len(other_rows) == 2
    assert sum(r["is_latest_known"] for r in other_rows) == 1
    assert sum(r["is_latest_known"] for r in body["releases"]) == 1


# ---------------------------------------------------------------------------
# Bitcoin Core: manual entry, no GitHub call at all
# ---------------------------------------------------------------------------

BTC_SHA = "d4" * 20
BTC_OLDER_SHA = "e5" * 20
BTC_TAG = "v27.0"
BTC_OLDER_TAG = "v26.0"


def _manual_payload(**overrides):
    payload = {
        "version_tag": BTC_TAG,
        "commit_sha": BTC_SHA,
        "released_at": "2024-04-25T00:00:00Z",
    }
    payload.update(overrides)
    return payload


def test_manual_release_is_stored(client):
    response = client.post(
        "/clients/bitcoin_core/releases/manual", json=_manual_payload()
    )

    assert response.status_code == 201
    body = response.json()
    assert body["version_tag"] == BTC_TAG
    assert body["commit_sha"] == BTC_SHA
    assert body["released_at"] == "2024-04-25T00:00:00Z"
    assert body["is_latest_known"] is True

    listed = client.get("/clients/bitcoin_core/releases").json()
    assert len(listed) == 1
    assert listed[0]["version_tag"] == BTC_TAG


def test_manual_release_makes_no_github_call(client, monkeypatch):
    """Bitcoin Core has no automated path; entry must not reach GitHub.

    The guard blocks DNS for GitHub only, so the test still uses the real
    Postgres connection while any outbound API call would fail loudly.
    """
    import socket

    from app.adapters import bitcoin_core

    assert not hasattr(bitcoin_core, "discover_releases")

    real_getaddrinfo = socket.getaddrinfo

    def guard(host, *args, **kwargs):
        if host and "github" in str(host).lower():
            raise AssertionError(f"manual entry must not reach GitHub: {host}")
        return real_getaddrinfo(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", guard)

    response = client.post(
        "/clients/bitcoin_core/releases/manual", json=_manual_payload()
    )

    assert response.status_code == 201
    assert client.get("/clients/bitcoin_core/releases").json()[0]["version_tag"] == BTC_TAG


def test_manual_release_is_idempotent_on_repeat(client):
    first = client.post(
        "/clients/bitcoin_core/releases/manual", json=_manual_payload()
    )
    second = client.post(
        "/clients/bitcoin_core/releases/manual", json=_manual_payload()
    )

    assert first.status_code == 201
    # Already stored, so this refreshes rather than creating a duplicate.
    assert second.status_code == 200
    assert second.json()["id"] == first.json()["id"]
    assert len(client.get("/clients/bitcoin_core/releases").json()) == 1


def test_manual_release_updates_a_changed_sha(client):
    client.post("/clients/bitcoin_core/releases/manual", json=_manual_payload())

    updated = client.post(
        "/clients/bitcoin_core/releases/manual",
        json=_manual_payload(commit_sha=BTC_OLDER_SHA),
    )

    assert updated.status_code == 200
    assert updated.json()["commit_sha"] == BTC_OLDER_SHA
    assert len(client.get("/clients/bitcoin_core/releases").json()) == 1


def test_manual_release_flags_only_the_newest(client):
    client.post(
        "/clients/bitcoin_core/releases/manual",
        json=_manual_payload(
            version_tag=BTC_OLDER_TAG, released_at="2023-04-20T00:00:00Z"
        ),
    )
    client.post("/clients/bitcoin_core/releases/manual", json=_manual_payload())

    rows = client.get("/clients/bitcoin_core/releases").json()

    assert [r["version_tag"] for r in rows] == [BTC_TAG, BTC_OLDER_TAG]
    assert [r["is_latest_known"] for r in rows] == [True, False]


def test_manual_release_normalises_uppercase_sha(client):
    response = client.post(
        "/clients/bitcoin_core/releases/manual",
        json=_manual_payload(commit_sha=BTC_SHA.upper()),
    )

    assert response.status_code == 201
    assert response.json()["commit_sha"] == BTC_SHA


def test_manual_release_rejects_short_sha(client):
    response = client.post(
        "/clients/bitcoin_core/releases/manual", json=_manual_payload(commit_sha="abc1234")
    )

    assert response.status_code == 422
    detail = response.json()["detail"]
    assert "40" in detail
    assert "7 characters" in detail
    assert client.get("/clients/bitcoin_core/releases").json() == []


def test_manual_release_rejects_non_hex_sha(client):
    response = client.post(
        "/clients/bitcoin_core/releases/manual",
        json=_manual_payload(commit_sha="z" * 40),
    )

    assert response.status_code == 422
    assert "hexadecimal" in response.json()["detail"]
    assert client.get("/clients/bitcoin_core/releases").json() == []


def test_manual_release_rejects_blank_fields(client):
    for field in ("version_tag", "commit_sha"):
        response = client.post(
            "/clients/bitcoin_core/releases/manual",
            json=_manual_payload(**{field: "   "}),
        )
        assert response.status_code == 422, field
        assert "required" in response.json()["detail"], field


def test_manual_release_rejects_unparseable_released_at(client):
    response = client.post(
        "/clients/bitcoin_core/releases/manual",
        json=_manual_payload(released_at="not-a-date"),
    )

    assert response.status_code == 422


def test_manual_release_rejects_missing_body_fields(client):
    assert (
        client.post("/clients/bitcoin_core/releases/manual", json={}).status_code
        == 422
    )
    assert (
        client.post(
            "/clients/bitcoin_core/releases/manual", json={"version_tag": "v1"}
        ).status_code
        == 422
    )


def test_manual_release_rejected_for_automated_client(client):
    response = client.post("/clients/geth/releases/manual", json=_manual_payload())

    assert response.status_code == 400
    assert "automated discovery" in response.json()["detail"]


def test_manual_release_unknown_client_returns_404(client):
    assert (
        client.post("/clients/nope/releases/manual", json=_manual_payload()).status_code
        == 404
    )


def test_add_manual_release_unit_validation():
    """The adapter is the authoritative validator, independent of HTTP."""
    from datetime import datetime, timezone

    from app.adapters.bitcoin_core import InvalidManualRelease, add_manual_release

    ok = add_manual_release(
        "v27.0", BTC_SHA.upper(), "2024-04-25T00:00:00Z"
    )
    assert ok.version_tag == "v27.0"
    assert ok.commit_sha == BTC_SHA
    assert ok.released_at == datetime(2024, 4, 25, tzinfo=timezone.utc)

    # A naive datetime is treated as UTC rather than rejected.
    naive = add_manual_release("v27.0", BTC_SHA, datetime(2024, 4, 25))
    assert naive.released_at == datetime(2024, 4, 25, tzinfo=timezone.utc)

    # Tags are trimmed.
    assert add_manual_release("  v27.0 ", BTC_SHA, datetime(2024, 4, 25)).version_tag == "v27.0"

    for bad in (
        ("", BTC_SHA, datetime(2024, 4, 25)),
        ("v1", "", datetime(2024, 4, 25)),
        ("v1", "abc1234", datetime(2024, 4, 25)),
        ("v1", "z" * 40, datetime(2024, 4, 25)),
        ("v1", "g" * 40, datetime(2024, 4, 25)),
        ("v1", BTC_SHA, "whenever"),
        ("v1", BTC_SHA, None),
        (123, BTC_SHA, datetime(2024, 4, 25)),
        ("v1", None, datetime(2024, 4, 25)),
        ("v1", BTC_SHA + "0", datetime(2024, 4, 25)),
        ("x" * 256, BTC_SHA, datetime(2024, 4, 25)),
    ):
        with pytest.raises(InvalidManualRelease):
            add_manual_release(*bad)
