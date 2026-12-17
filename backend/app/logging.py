"""Structured logging setup for SecureVault-AI."""

import logging
import sys


def configure_logging(level: str = "INFO") -> logging.Logger:
    """Configure root and application loggers consistently."""
    numeric_level = getattr(logging, level.upper(), logging.INFO)

    logging.basicConfig(
        level=numeric_level,
        format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
        handlers=[logging.StreamHandler(sys.stdout)],
        force=True,
    )

    logger = logging.getLogger("securevault")
    logger.setLevel(numeric_level)
    return logger
