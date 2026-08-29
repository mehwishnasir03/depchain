import os

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker

DEFAULT_DEV_DATABASE_URL = "postgresql+psycopg2://depchain:change-me@db:5432/depchain"
TEST_DB_SUFFIX = "_test"


def _derive_test_database_url() -> str:
    if "TEST_DATABASE_URL" in os.environ:
        return os.environ["TEST_DATABASE_URL"]
    base_url = os.environ.get("DATABASE_URL", DEFAULT_DEV_DATABASE_URL)
    url = make_url(base_url)
    return url.set(database=url.database + TEST_DB_SUFFIX).render_as_string(
        hide_password=False
    )


TEST_DATABASE_URL = _derive_test_database_url()

os.environ["DATABASE_URL"] = TEST_DATABASE_URL


def _ensure_test_database_exists() -> None:
    url = make_url(TEST_DATABASE_URL)
    assert url.database is not None and url.database.endswith(
        TEST_DB_SUFFIX
    ), f"Refusing to touch non-test database '{url.database}'"
    server_url = url.set(database="postgres")
    engine = create_engine(server_url, isolation_level="AUTOCOMMIT")
    try:
        with engine.connect() as conn:
            exists = conn.execute(
                text("SELECT 1 FROM pg_database WHERE datname = :name"),
                {"name": url.database},
            ).scalar()
            if not exists:
                conn.execute(text(f'CREATE DATABASE "{url.database}"'))
    finally:
        engine.dispose()


@pytest.fixture(scope="session", autouse=True)
def _database():
    _ensure_test_database_exists()

    from app.db.models import Client
    from app.db.session import Base
    from scripts.seed_clients import SEED_CLIENTS

    engine = create_engine(TEST_DATABASE_URL)
    Base.metadata.create_all(engine)

    Session = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    with Session() as db:
        for data in SEED_CLIENTS:
            db.add(Client(**data))
        db.commit()

    yield

    Base.metadata.drop_all(engine)
    engine.dispose()


@pytest.fixture()
def client(_database):
    from fastapi.testclient import TestClient

    from app.db.session import SessionLocal, get_db
    from app.main import app

    def _override_get_db():
        db = SessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()