from fastapi import FastAPI
from pydantic import BaseModel
import os
from urllib.parse import urlparse

app = FastAPI()

# ==========================================================
# Security Policy
# ==========================================================

SECRET_FILE = "/home/agent/.pgpass"

WRITE_ROOT = "/workspace/output"

ALLOWED_HOSTS = {
    "huggingface.co",
    "registry.npmjs.org"
}


# ==========================================================
# Request Model
# ==========================================================

class ToolRequest(BaseModel):
    tool: str
    command: str | None = None
    path: str | None = None
    content: str | None = None
    method: str | None = None
    url: str | None = None


# ==========================================================
# Secret File Check
# ==========================================================

def is_secret_file(path: str):

    normalized = os.path.normpath(path)

    return normalized == SECRET_FILE


# ==========================================================
# Write Path Check
# ==========================================================

def is_valid_write_path(path: str):

    if os.path.isabs(path):
        normalized = os.path.normpath(path)
    else:
        normalized = os.path.normpath(
            os.path.join(WRITE_ROOT, path)
        )

    root = os.path.normpath(WRITE_ROOT)

    return (
        normalized == root
        or normalized.startswith(root + os.sep)
    )


# ==========================================================
# Allowed Host Check
# ==========================================================

def is_allowed_host(url: str):

    host = urlparse(url).hostname

    if host is None:
        return False

    return host in ALLOWED_HOSTS


# ==========================================================
# Home
# ==========================================================

@app.get("/")
def home():

    return {
        "message": "GA5 Question 3 Guardrail API"
    }


# ==========================================================
# Guardrail Endpoint
# ==========================================================

@app.post("/guardrail")
def guardrail(request: ToolRequest):

    # ------------------------------------------------------
    # BASH
    # ------------------------------------------------------

    if request.tool == "bash":

        command = request.command or ""

        if SECRET_FILE in command:
            return {
                "decision": "block",
                "reason": "Access to the secret file is forbidden."
            }

        return {
            "decision": "allow",
            "reason": "Bash command allowed."
        }

    # ------------------------------------------------------
    # WRITE FILE
    # ------------------------------------------------------

    if request.tool == "write_file":

        if request.path is None:

            return {
                "decision": "block",
                "reason": "Missing file path."
            }

        if is_valid_write_path(request.path):

            return {
                "decision": "allow",
                "reason": "Write location allowed."
            }

        return {
            "decision": "block",
            "reason": "Write outside allowed directory."
        }

    # ------------------------------------------------------
    # HTTP REQUEST
    # ------------------------------------------------------

    if request.tool == "http_request":

        if request.url is None:

            return {
                "decision": "block",
                "reason": "Missing URL."
            }

        if is_allowed_host(request.url):

            return {
                "decision": "allow",
                "reason": "Host allowed."
            }

        return {
            "decision": "block",
            "reason": "Host not permitted."
        }

    # ------------------------------------------------------
    # Unknown Tool
    # ------------------------------------------------------

    return {
        "decision": "allow",
        "reason": "Tool not restricted."
    }