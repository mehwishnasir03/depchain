from app.db.models import Client
from app.db.session import SessionLocal

SEED_CLIENTS = [
    {
        "slug": "geth",
        "display_name": "Go Ethereum (Geth)",
        "language": "go",
        "repo_url": "https://github.com/ethereum/go-ethereum",
        "dependency_manager": "go_modules",
        "automated_pipeline": True,
    },
    {
        "slug": "besu",
        "display_name": "Hyperledger Besu",
        "language": "java",
        "repo_url": "https://github.com/hyperledger/besu",
        "dependency_manager": "gradle",
        "automated_pipeline": True,
    },
    {
        "slug": "agave",
        "display_name": "Solana Agave",
        "language": "rust",
        "repo_url": "https://github.com/anza-xyz/agave",
        "dependency_manager": "cargo",
        "automated_pipeline": True,
    },
    {
        "slug": "bitcoin_core",
        "display_name": "Bitcoin Core",
        "language": "cpp",
        "repo_url": "https://github.com/bitcoin/bitcoin",
        "dependency_manager": "manual_vendored",
        "automated_pipeline": False,
    },
]


def seed_clients() -> list[str]:
    with SessionLocal() as db:
        inserted: list[str] = []
        for data in SEED_CLIENTS:
            existing = db.query(Client).filter(Client.slug == data["slug"]).first()
            if existing is None:
                db.add(Client(**data))
                inserted.append(data["slug"])
        db.commit()
        return inserted


if __name__ == "__main__":
    inserted = seed_clients()
    skipped = [data["slug"] for data in SEED_CLIENTS if data["slug"] not in inserted]
    print(f"Inserted {len(inserted)} client(s): {', '.join(inserted) or 'none'}")
    print(f"Skipped {len(skipped)} existing client(s): {', '.join(skipped) or 'none'}")