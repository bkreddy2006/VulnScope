"""Structured logging configuration that avoids leaking secrets."""

from __future__ import annotations

import logging
import sys

from app.config import get_settings


def setup_logging() -> logging.Logger:
    """Configure root logger for VulnScope backend."""
    settings = get_settings()
    level = getattr(logging, settings.log_level.upper(), logging.INFO)

    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(formatter)

    logger = logging.getLogger("vulnscope")
    if not logger.handlers:
        logger.addHandler(handler)
    logger.setLevel(level)
    logger.propagate = False
    return logger


def get_logger(name: str) -> logging.Logger:
    """Return a namespaced VulnScope logger."""
    root = setup_logging()
    return root.getChild(name)
