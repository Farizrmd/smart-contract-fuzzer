"""Configuration management."""

import os
from pydantic import BaseModel
from dotenv import load_dotenv

load_dotenv()


class Settings(BaseModel):
    openai_api_key: str = os.getenv("OPENAI_API_KEY", "")
    openai_model: str = os.getenv("OPENAI_MODEL", "gpt-4")
    use_ai_analysis: bool = os.getenv("USE_AI_ANALYSIS", "true").lower() == "true"
    slither_timeout: int = int(os.getenv("SLITHER_TIMEOUT", "120"))
    port: int = int(os.getenv("PORT", "8002"))
    log_level: str = os.getenv("LOG_LEVEL", "INFO")


settings = Settings()
