from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    DATABASE_URL: str = "postgresql+psycopg2://depchain:change-me@db:5432/depchain"
    ENVIRONMENT: str = "development"

    # Optional. When set, sent to GitHub as a bearer token. GitHub allows only
    # 60 unauthenticated requests/hour, which is not enough to resolve the
    # commit SHA of every client release; a token raises that to 5000/hour.
    # Leave unset (or empty) to call GitHub anonymously with the lower limit.
    GITHUB_TOKEN: str | None = None


settings = Settings()
