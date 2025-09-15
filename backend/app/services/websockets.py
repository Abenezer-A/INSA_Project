import json
from typing import List
from fastapi import WebSocket

class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)
        print(f"[WebSocket Manager] New connection. Total: {len(self.active_connections)}")

    def disconnect(self, websocket: WebSocket):
        self.active_connections.remove(websocket)
        print(f"[WebSocket Manager] Connection closed. Total: {len(self.active_connections)}")

    async def broadcast(self, message: dict):
        # Convert Pydantic models to JSON-serializable dicts
        # A bit of a hack, but works for this structure
        json_string = json.dumps(message, default=str)
        
        for connection in self.active_connections:
            await connection.send_text(json_string)

manager = ConnectionManager()