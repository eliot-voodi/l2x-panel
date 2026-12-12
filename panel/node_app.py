"""Slim L2X node entrypoint — agent API only, no dual-slot / admin UI loops.

Set ``L2X_SLIM_NODE=1`` before importing ``app`` so startup skips bots, sub
servers, and master-only background threads. ASGI app is still the FastAPI
``app`` object (same ``/agent/*`` + ``/health`` handlers).
"""
from __future__ import annotations

import os

os.environ.setdefault("L2X_SLIM_NODE", "1")

from app import app  # noqa: E402

__all__ = ["app"]
