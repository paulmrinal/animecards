"""Production WSGI entrypoint for Gunicorn (Cloud Run, Fly.io, Render)."""

import logging
import os

from animecards.app import create_app

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)

app = create_app()
