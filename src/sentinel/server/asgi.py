"""ASGI entry point: ``uvicorn sentinel.server.asgi:app``."""

from sentinel.server.app import create_app

app = create_app()
