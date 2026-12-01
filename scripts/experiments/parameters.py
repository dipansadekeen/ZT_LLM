"""Expose shared prompt settings for package and direct script execution."""

from pathlib import Path
import sys

if not __package__:
    repository_root = Path(__file__).resolve().parents[2]
    if str(repository_root) not in sys.path:
        sys.path.insert(0, str(repository_root))

from config.internal import prompt_parameters
