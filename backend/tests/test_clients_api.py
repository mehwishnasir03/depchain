from scripts.seed_clients import SEED_CLIENTS


def test_list_clients_returns_all_seeded_clients(client):
    response = client.get("/clients")

    assert response.status_code == 200
    payload = response.json()
    assert len(payload) == len(SEED_CLIENTS)

    seed_by_slug = {data["slug"]: data for data in SEED_CLIENTS}
    returned_by_slug = {item["slug"]: item for item in payload}
    assert set(returned_by_slug) == set(seed_by_slug)
    for slug, item in returned_by_slug.items():
        for field, value in seed_by_slug[slug].items():
            assert item[field] == value


def test_get_client_by_slug(client):
    response = client.get("/clients/geth")

    assert response.status_code == 200
    body = response.json()
    assert body["slug"] == "geth"
    assert body["display_name"] == "Go Ethereum (Geth)"
    assert body["automated_pipeline"] is True


def test_get_client_unknown_slug_returns_404(client):
    response = client.get("/clients/does-not-exist")

    assert response.status_code == 404
    assert response.json()["detail"] == "Client with slug 'does-not-exist' not found"