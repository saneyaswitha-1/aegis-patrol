from http.server import HTTPServer, BaseHTTPRequestHandler
import json
from datetime import datetime

class AlertHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        payload = json.loads(self.rfile.read(length).decode("utf-8"))
        print(f"\n[{datetime.now().strftime('%H:%M:%S')}] 🚨 CYBER CRIME WEBHOOK RECEIVED:", flush=True)
        print(json.dumps(payload, indent=2), flush=True)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"status": "dispatched"}')

    def log_message(self, format, *args):
        pass

print("AegisPatrol Alert & Payment Shield Webhook listening on http://localhost:5678/webhook/aegis-alert ...", flush=True)
HTTPServer(("localhost", 5678), AlertHandler).serve_forever()