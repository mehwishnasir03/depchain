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

    # Optional AI explanations (off unless all three are set). Any
    # OpenAI-compatible chat-completions endpoint works, for example Huawei
    # Cloud ModelArts Studio (MaaS). LLM_BASE_URL is the base that
    # "/chat/completions" is appended to.
    LLM_BASE_URL: str | None = None
    LLM_API_KEY: str | None = None
    LLM_MODEL: str | None = None
    LLM_TIMEOUT_SECONDS: float = 60.0
    # Ask the endpoint for a JSON object reply. Turn off if a model rejects
    # the response_format parameter.
    LLM_JSON_MODE: bool = True

    # Memory limit for the govulncheck sandbox. Whole-repository symbol scans
    # of a large node client are memory-hungry; exit code 137 means the
    # container was killed, usually for running out of memory.
    GOVULNCHECK_MEMORY_LIMIT: str = "6g"


settings = Settings()
