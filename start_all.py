import subprocess
import sys

subprocess.Popen([sys.executable, "webhook_server.py"])
subprocess.Popen([sys.executable, "-m", "http.server", "8000"])
subprocess.run([sys.executable, "-m", "streamlit", "run", "dashboard.py"])