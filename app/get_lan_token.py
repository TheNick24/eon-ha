"""LAN-Token für die iONA/E.ON Box über die Web-API generieren und speichern.

Benötigt einen gültigen Web-Token (WebToken.env).
Speichert das Ergebnis in LanToken.env.

Cloud-Aufruf über urllib (fetch_utils.n2g_request_json), weil Cloudflare die
TLS-Signatur von `requests` blockt (HTTP 403).
"""

import json
import os
import logging

try:  # als Paket (Home Assistant)
    from .fetch_utils import write_env_atomic, n2g_request_json
except ImportError:  # direkter Aufruf: python app/get_lan_token.py
    from fetch_utils import write_env_atomic, n2g_request_json  # type: ignore[no-redef]

_LOGGER = logging.getLogger(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ENV_DIR = os.path.join(BASE_DIR, "env")

LAN_TOKEN_URL = "https://api.n2g-iona.net/v2/lan/token"


def _read_env(filename: str) -> dict:
    env: dict[str, str] = {}
    filepath = os.path.join(ENV_DIR, filename)
    try:
        with open(filepath, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line and "=" in line and not line.startswith("#"):
                    k, v = line.split("=", 1)
                    env[k.strip()] = v.strip().strip('"')
    except FileNotFoundError:
        pass
    return env


def _save_token(token_data: dict) -> None:
    filepath = os.path.join(ENV_DIR, "LanToken.env")
    write_env_atomic(filepath, token_data)
    _LOGGER.debug("LAN-Token gespeichert in %s", filepath)


def run() -> bool:
    """Hole einen neuen LAN-Token. Gibt True bei Erfolg zurück."""
    web_env = _read_env("WebToken.env")
    access_token = web_env.get("ACCESS_TOKEN")

    if not access_token:
        _LOGGER.error("ACCESS_TOKEN nicht in WebToken.env gesetzt")
        return False

    try:
        status, text = n2g_request_json(
            LAN_TOKEN_URL,
            method="GET",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        if status == 401:
            _LOGGER.warning("LAN-Token: 401 – Web-Token ungültig")
            return False
        if status != 200:
            _LOGGER.error("LAN-Token: HTTP %d %s", status, text[:200])
            return False
        _save_token(json.loads(text))
        _LOGGER.info("Neuer LAN-Token erfolgreich gespeichert")
        return True
    except (ValueError, OSError) as err:
        _LOGGER.error("Fehler beim LAN-Token-Abruf: %s", err)
        return False


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    raise SystemExit(0 if run() else 1)
