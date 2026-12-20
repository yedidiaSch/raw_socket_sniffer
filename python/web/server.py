"""
server.py — FastAPI bridge between the C sniffer's datagram stream and the browser.

  C sniffer --JSON datagrams (unix:@sniffer-dashboard)--> [asyncio] --> Collector
                                                          |
                              WebSocket /ws  <-- 3 Hz snapshot broadcast

Run from this directory:
    uvicorn server:app --host 127.0.0.1 --port 8080
or simply:
    python server.py [--dashboard ENDPOINT]

ENDPOINT defaults to $SNIFFER_DASHBOARD, then unix:@sniffer-dashboard; use
udp:0.0.0.0:5005 to receive from a sniffer on another machine. Only one
consumer can bind an endpoint, so run EITHER the rich TUI (python/app.py) OR
this web dashboard, not both.
"""

import asyncio
import json
import contextlib
import os
import re
import sys
from pathlib import Path

# Allow `python /path/to/web/server.py` from any working directory, and import
# the shared endpoint module from python/.
_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
sys.path.insert(0, os.path.dirname(_HERE))

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from collector import Collector
import dashboard_endpoint

PUSH_HZ = 3

STATIC = Path(__file__).parent / "static"

collector = Collector()
ws_clients: set[WebSocket] = set()


class _DatagramProtocol(asyncio.DatagramProtocol):
    def datagram_received(self, data, addr):
        try:
            collector.ingest(json.loads(data.decode("utf-8", "replace")))
        except (ValueError, json.JSONDecodeError):
            pass  # ignore malformed datagrams


async def _broadcaster():
    """Push one aggregated snapshot to all browsers at a fixed cadence."""
    while True:
        await asyncio.sleep(1 / PUSH_HZ)
        if not ws_clients:
            continue
        payload = json.dumps(collector.snapshot())
        dead = set()
        for ws in ws_clients:
            try:
                await ws.send_text(payload)
            except Exception:
                dead.add(ws)
        ws_clients.difference_update(dead)


@contextlib.asynccontextmanager
async def lifespan(app: FastAPI):
    loop = asyncio.get_running_loop()
    sock = dashboard_endpoint.open_receiver()
    print(f"[*] Receiving sniffer data on {dashboard_endpoint.resolve()}")
    transport, _ = await loop.create_datagram_endpoint(_DatagramProtocol, sock=sock)
    task = asyncio.create_task(_broadcaster())
    try:
        yield
    finally:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        transport.close()


app = FastAPI(title="WiFi Analyzer", lifespan=lifespan)


@app.get("/", response_class=HTMLResponse)
async def index():
    return (STATIC / "index.html").read_text()


# ---------- benchmarks ----------
_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
_BENCH_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+\.json$")


def bench_results_dir() -> Path:
    """repo/bench/results, overridable with $SNIFFER_BENCH_RESULTS (read per request)."""
    env = os.environ.get("SNIFFER_BENCH_RESULTS")
    return Path(env) if env else _REPO_ROOT / "bench" / "results"


@app.get("/bench", response_class=HTMLResponse)
async def bench_page():
    return (STATIC / "bench.html").read_text()


@app.get("/api/bench/results")
async def bench_list():
    d = bench_results_dir()
    items = []
    if d.is_dir():
        for f in d.glob("*.json"):
            if not _BENCH_NAME_RE.match(f.name) or not f.is_file():
                continue
            # Same rule as the single-file route: nothing that resolves outside the dir.
            if f.is_symlink() or f.resolve().parent != d.resolve():
                continue
            try:
                doc = json.loads(f.read_text())
                if not isinstance(doc, dict):
                    continue
            except (OSError, ValueError):
                continue
            runs = doc.get("runs")
            items.append({
                "name": f.name,
                "label": doc.get("label"),
                "mode": doc.get("mode"),
                "created": doc.get("created"),
                "git_sha": doc.get("git_sha"),
                "runs": len(runs) if isinstance(runs, list) else 0,
                "_mtime": f.stat().st_mtime,
            })
    items.sort(key=lambda i: (str(i["created"] or ""), i["_mtime"]), reverse=True)
    for i in items:
        del i["_mtime"]
    return items


@app.get("/api/bench/results/{name}")
async def bench_get(name: str):
    if not _BENCH_NAME_RE.match(name) or name.startswith(".."):
        raise HTTPException(404, "not found")
    base = bench_results_dir().resolve()
    path = (base / name).resolve()
    if path.parent != base or not path.is_file():
        raise HTTPException(404, "not found")
    try:
        return JSONResponse(json.loads(path.read_text()))
    except (OSError, ValueError):
        raise HTTPException(404, "not found")


@app.get("/api/state")
async def state():
    return collector.snapshot()


@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket):
    await ws.accept()
    ws_clients.add(ws)
    try:
        # We don't expect client messages; this just detects disconnect.
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        ws_clients.discard(ws)


app.mount("/static", StaticFiles(directory=str(STATIC)), name="static")


if __name__ == "__main__":
    import argparse
    import uvicorn
    ap = argparse.ArgumentParser(description="Sniffer web dashboard")
    ap.add_argument("--dashboard", help="sniffer endpoint (default: %s)"
                    % dashboard_endpoint.DEFAULT_ENDPOINT)
    ap.add_argument("--port", type=int, default=8080, help="HTTP port on 127.0.0.1 (default: 8080)")
    args = ap.parse_args()
    if args.dashboard:
        os.environ[dashboard_endpoint.ENV_VAR] = args.dashboard
    uvicorn.run(app, host="127.0.0.1", port=args.port)
