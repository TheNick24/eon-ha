"""Web-Token von der iONA/E.ON Auth-API holen und speichern.

Nutzt bevorzugt den Refresh-Token aus WebToken.env.
Credentials (Username/Passwort) werden nur als Fallback benötigt
und vom Aufrufer übergeben (nicht aus .env gelesen).

Alle Cloud-Aufrufe laufen über urllib (siehe fetch_utils.n2g_request_json),
weil Cloudflare die TLS-Signatur von `requests` blockt (HTTP 403).
"""

import json
import os
import logging

try:  # als Paket (Home Assistant)
    from .fetch_utils import write_env_atomic, n2g_request_json
except ImportError:  # direkter Aufruf: python app/get_web_token.py
    from fetch_utils import write_env_atomic, n2g_request_json  # type: ignore[no-redef]

_LOGGER = logging.getLogger(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ENV_DIR = os.path.join(BASE_DIR, "env")

# E.ON Smart Control (NET2GRID). Für iONA/enviaM wäre das
# "https://webapp.iona-energy.com/auth".
AUTH_URL = "https://smartcontrol.eon.de/auth"


def _post_auth(data: dict) -> tuple[int, str]:
    """POST an die Auth-API. Liefert (HTTP-Status, Antworttext)."""
    return n2g_request_json(AUTH_URL, method="POST", payload=data)


def _read_env(filename: str) -> dict:
    """Liest eine .env Datei als dict (ohne os.environ zu verändern)."""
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
    """Speichert Token-Daten in WebToken.env (atomar, siehe write_env_atomic)."""
    filepath = os.path.join(ENV_DIR, "WebToken.env")
    write_env_atomic(filepath, token_data)
    _LOGGER.debug("Web-Token gespeichert in %s", filepath)


def refresh() -> bool:
    """Erneuere den Access-Token mit dem gespeicherten Refresh-Token."""
    web_env = _read_env("WebToken.env")
    refresh_token = web_env.get("REFRESH_TOKEN")

    if not refresh_token:
        _LOGGER.warning("Kein REFRESH_TOKEN in WebToken.env vorhanden")
        return False

    data = {"method": "refresh", "refresh_token": refresh_token}

    try:
        status, text = _post_auth(data)
        if status != 200:
            _LOGGER.warning(
                "Refresh fehlgeschlagen: HTTP %d %s", status, text[:200]
            )
            return False
        _save_token(json.loads(text))
        _LOGGER.info("Token erfolgreich per Refresh erneuert")
        return True
    except (ValueError, OSError) as err:
        _LOGGER.warning("Refresh fehlgeschlagen: %s – versuche Login", err)
        return False


def run(username: str = "", password: str = "", use_refresh: bool = True) -> bool:
    """Hole einen neuen Web-Token.

    Versucht zuerst den Refresh-Token, fällt bei Fehler auf Login zurück.
    Credentials werden als Parameter übergeben (aus HA ConfigEntry).
    Mit use_refresh=False wird direkt per Login authentifiziert.
    """
    if use_refresh and refresh():
        return True

    if not username or not password:
        _LOGGER.error("Refresh fehlgeschlagen und keine Credentials vorhanden")
        return False

    data = {"method": "login", "username": username, "password": password}

    try:
        status, text = _post_auth(data)
        if status != 200:
            _LOGGER.error(
                "Fehler beim Web-Token-Abruf: HTTP %d %s", status, text[:200]
            )
            return False
        _save_token(json.loads(text))
        _LOGGER.info("Neuer Web-Token erfolgreich per Login gespeichert")
        return True
    except (ValueError, OSError) as err:
        _LOGGER.error("Fehler beim Web-Token-Abruf: %s", err)
        return False


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    success = run()
    raise SystemExit(0 if success else 1)
