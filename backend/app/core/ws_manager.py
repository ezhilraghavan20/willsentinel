"""
Manages WebSocket connections so newly ingested flows and threat events
can be pushed to the dashboard the instant they happen, instead of the
frontend polling. This is what makes the dashboard feel "live".
"""
import logging
from fastapi import WebSocket

logger = logging.getLogger("willsentinel.ws")


class ConnectionManager:
    def __init__(self):
        self.active: list[WebSocket] = []

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.active.append(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        if websocket in self.active:
            self.active.remove(websocket)

    async def broadcast(self, message: dict) -> None:
        dead: list[WebSocket] = []
        for ws in self.active:
            try:
                await ws.send_json(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)


manager = ConnectionManager()
