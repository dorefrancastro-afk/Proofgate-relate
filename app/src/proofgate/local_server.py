"""Reserve the local port before any ProofGate lifespan can open data."""

from errno import EADDRINUSE
from socket import create_server

import uvicorn


_HOST = "127.0.0.1"


def serve_local(port: int, create_app) -> None:
    if not 1 <= port <= 65535:
        raise SystemExit("INVALID_PORT: el puerto local debe estar entre 1 y 65535.")
    try:
        listener = create_server((_HOST, port))
    except OSError as error:
        code = "PORT_IN_USE" if error.errno == EADDRINUSE else "LOOPBACK_BIND_FAILED"
        raise SystemExit(f"{code}: no se pudo reservar {_HOST}:{port}.") from None

    with listener:
        config = uvicorn.Config(
            create_app(), host=_HOST, port=port, workers=1, reload=False,
            proxy_headers=False, ws="none", loop="asyncio", http="h11", access_log=False,
        )
        server = uvicorn.Server(config)
        server.run(sockets=[listener])
        if not server.started:
            raise SystemExit("STARTUP_FAILED: el servidor local no se inició.")
