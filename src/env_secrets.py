"""
Environment Secrets Resolution

Resolves API secrets (HF token, W&B key) from multiple sources with
clear priority ordering:
1. Value provided in HTTP request (TrainingConfig)
2. Value configured in .env file / environment variable (via Settings)

This allows users to configure secrets once in .env and never send
them in HTTP requests.
"""

import os
from typing import Optional

from config import settings


def resolve_hf_token(request_token: Optional[str] = None) -> Optional[str]:
    """Resolve HuggingFace token: request value > settings > env var."""
    return (
        request_token
        or settings.hf_token
        or os.getenv("HF_TOKEN")
    )


def resolve_wandb_key(request_key: Optional[str] = None) -> Optional[str]:
    """Resolve W&B API key: request value > settings > env var."""
    return (
        request_key
        or settings.wandb_api_key
        or os.getenv("WANDB_API_KEY")
    )


def get_configured_secrets() -> dict:
    """
    Return which secrets are configured in the environment (via .env or env vars).
    Returns boolean flags only - never exposes actual secret values.
    """
    return {
        "hf_token": bool(settings.hf_token or os.getenv("HF_TOKEN")),
        "wandb_api_key": bool(settings.wandb_api_key or os.getenv("WANDB_API_KEY")),
    }
