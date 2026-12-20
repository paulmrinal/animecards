"""Local threaded WSGI runner for development and personal use."""

from __future__ import annotations

import logging
import os
import socket
from socketserver import ThreadingMixIn
import threading
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

from .app import create_app


class _ThreadingWSGIServer(ThreadingMixIn, WSGIServer):
  daemon_threads = True
  allow_reuse_address = True


class _ThreadingWSGIServerV6(_ThreadingWSGIServer):
  address_family = socket.AF_INET6


class _QuietHandler(WSGIRequestHandler):
  """Logs only HTTP method, path (without query), and status code."""

  def log_message(self, format: str, *args: object) -> None:
    logging.getLogger("animecards.http").info(
        "%s - %s", self.address_string(), format % args
    )


def _expand_hosts(raw_host: str) -> list[str]:
  if raw_host.lower() == "localhost":
    return ["127.0.0.1", "::1"]
  hosts = [h.strip() for h in raw_host.split(",") if h.strip()]
  return hosts or ["127.0.0.1"]


def _bind_server(host: str, port: int, app: object) -> WSGIServer:
  is_ipv6 = ":" in host
  server_cls = _ThreadingWSGIServerV6 if is_ipv6 else _ThreadingWSGIServer
  return make_server(
      host,
      port,
      app,
      server_class=server_cls,
      handler_class=_QuietHandler,
  )


def main() -> None:
  logging.basicConfig(
      level=os.environ.get("LOG_LEVEL", "INFO").upper(),
      format="%(asctime)s %(levelname)s %(name)s: %(message)s",
  )
  logger = logging.getLogger("animecards")
  # Default strictly to loopback (127.0.0.1 and ::1) for local safety.
  raw_host = os.environ.get("HOST", "localhost").strip() or "localhost"
  port = int(os.environ.get("PORT", "8080"))

  app = create_app()
  servers: list[WSGIServer] = []
  for host in _expand_hosts(raw_host):
    try:
      srv = _bind_server(host, port, app)
      servers.append(srv)
      fmt_host = f"[{host}]" if ":" in host else host
      logger.info(
          "AnimeCards listening on http://%s:%d (storage: %s)",
          fmt_host,
          port,
          "PostgreSQL" if app.config.is_postgres else str(app.config.sqlite_path),
      )
    except OSError as exc:
      logger.warning("Skipping bind on %s:%d (%s)", host, port, exc)

  if not servers:
    raise RuntimeError(f"Could not bind AnimeCards on any address for {raw_host}:{port}")

  threads = [
      threading.Thread(target=srv.serve_forever, daemon=True)
      for srv in servers[1:]
  ]
  for t in threads:
    t.start()

  try:
    servers[0].serve_forever()
  except KeyboardInterrupt:
    logger.info("Shutting down AnimeCards.")
  finally:
    for srv in servers:
      srv.shutdown()
      srv.server_close()


if __name__ == "__main__":
  main()
