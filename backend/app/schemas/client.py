from pydantic import BaseModel, ConfigDict


class ClientRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    slug: str
    display_name: str
    language: str
    repo_url: str
    dependency_manager: str
    automated_pipeline: bool