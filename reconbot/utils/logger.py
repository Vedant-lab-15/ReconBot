"""
Centralized logging using Rich for beautiful console output.
All modules should use get_logger(__name__) instead of print().
"""

import logging
from rich.logging import RichHandler
from rich.console import Console

console = Console(stderr=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(message)s",
    datefmt="[%X]",
    handlers=[RichHandler(console=console, rich_tracebacks=True, show_path=False)],
)


def get_logger(name: str) -> logging.Logger:
    """Return a named logger with Rich formatting."""
    return logging.getLogger(name)
