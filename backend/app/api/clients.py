from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.db.models import Client
from app.db.session import get_db
from app.schemas.client import ClientRead

router = APIRouter(prefix="/clients", tags=["clients"])


@router.get("", response_model=list[ClientRead])
def list_clients(db: Session = Depends(get_db)) -> list[Client]:
    return db.query(Client).order_by(Client.id).all()


@router.get("/{slug}", response_model=ClientRead)
def get_client(slug: str, db: Session = Depends(get_db)) -> Client:
    client = db.query(Client).filter(Client.slug == slug).first()
    if client is None:
        raise HTTPException(
            status_code=404, detail=f"Client with slug '{slug}' not found"
        )
    return client