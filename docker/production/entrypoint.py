#!/usr/bin/env python3
import os
import subprocess
import sys

CONFIG_PATH = "/etc/etebase-server/etebase-server.ini"
if not os.path.isfile(CONFIG_PATH):
    sys.exit(f"entrypoint: error: no configuration file found at {CONFIG_PATH}")

os.chdir("/app")
for args in (["manage.py", "migrate", "--noinput"], ["manage.py", "collectstatic", "--noinput"]):
    subprocess.run([sys.executable, *args], check=True)

os.execvp(sys.executable, [sys.executable, "-m", "uvicorn", "etebase_server.asgi:application",
                           "--host", "0.0.0.0", "--port", os.environ.get("PORT", "8000")])
