from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_env: str = "local"
    data_raw_dir: str = "data/raw"
    db_path: str = "data/security_poc.duckdb"
    enable_ai: bool = False
    gemini_api_key: str = ""
    gemini_model: str = "gemini-1.5-pro"
    gemini_base_url: str = "https://generativelanguage.googleapis.com"
    max_findings_per_asset: int = 25
    max_assets_per_batch: int = 20

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8")


settings = Settings()
