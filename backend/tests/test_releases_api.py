"""Tests for Geth release discovery.

No test here touches the network: the adapter's HTTP client is redirected to
an httpx.MockTransport that replays realistic GitHub payloads.
"""

from urllib.parse import unquote

import httpx
import pytest

from app.adapters import geth
from app.core.config import settings

GETH_RELEASES_PATH = "/repos/ethereum/go-ethereum/releases"


def _release(tag, published_at, *, draft=False, prerelease=False, target="release/1.13"):
    """A GitHub release object, using only documented fields."""
    return {
        "url": f"https://api.github.com{GETH_RELEASES_PATH}/{tag}",
        "html_url": f"https://github.com/ethereum/go-ethereum/releases/tag/{tag}",
        "tag_name": tag,
        "name": f"Geth {tag}",
        "draft": draft,
        "prerelease": prerelease,
        "target_commitish": target,
        "published_at": published_at,
        "created_at": published_at,
    }


def _ref(tag, sha, obj_type="commit"):
    """A git ref object as returned by /git/refs/tags/{tag}."""
    return {
        "ref": f"refs/tags/{tag}",
        "node_id": "MDM6UmVm",
        "url": f"https://api.github.com/repos/ethereum/go-ethereum/git/refs/tags/{tag}",
        "object": {
            "sha": sha,
            "type": obj_type,
            "url": "https://api.github.com/repos/ethereum/go-ethereum/git/commits",
        },
    }


class FakeGitHub:
    """Replays GitHub release/ref payloads and records what was requested."""

    def __init__(self, releases_by_page=None, refs=None, annotated_tags=None):
        self.releases_by_page = releases_by_page or {}
        self.refs = refs or {}
        self.annotated_tags = annotated_tags or {}
        self.requests = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path

        if path == GETH_RELEASES_PATH:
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
def install_github(monkeypatch):
    """Force the adapter's HTTP client to use a mock transport.

    The API layer calls discover_releases() without a transport, so the mock is
    bound here rather than passed through.
    """
    real_build_client = geth.build_client

    def _install(handler):
        mock = httpx.MockTransport(handler)
        monkeypatch.setattr(
            geth,
            "build_client",
            lambda transport=None: real_build_client(transport=mock),
        )
        return mock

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
    response = client.post("/clients/besu/releases/discover")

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
