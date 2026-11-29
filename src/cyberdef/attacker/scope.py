import logging
from typing import Any
from urllib.parse import urlsplit, urlunsplit

_log = logging.getLogger("cyberdef.attacker")


def _origin(url):
    if (url.scheme not in ("http", "https") or not url.hostname
            or url.username is not None or url.netloc.endswith(":")):
        raise ValueError("Expected an HTTP(S) origin without credentials")
    port = url.port if url.port is not None else {"http": 80, "https": 443}[url.scheme]
    if not port:
        raise ValueError("Invalid target port")
    return url.scheme, url.hostname, port


def target_url(configured: str, destination: str) -> str:
    """Keep the configured authority on every application request."""
    for value in (configured, destination):
        if not isinstance(value, str) or not value.isprintable() or " " in value or "\\" in value:
            raise ValueError("Invalid application URL")
    base = urlsplit(configured)
    origin = _origin(base)
    if base.query or base.fragment or destination.startswith("//"):
        raise ValueError("Invalid application URL")
    route = urlsplit(destination)
    if route.scheme or route.netloc:
        if _origin(route) != origin:
            raise ValueError("Destination is outside the configured application")
        path = route.path
    else:
        path = base.path.rstrip("/") + "/" + route.path.lstrip("/")
    return urlunsplit((base.scheme, base.netloc, path or "/", route.query, ""))


class SameOriginRequests:
    """Attacker requests stay on the app's origin and don't follow redirects."""

    def _do_request(self, action: dict[str, Any]) -> None:
        method = (action.get("method") or "GET").upper()
        path = action.get("path")
        if path is None or path == "":
            path = "/"
        entry: dict[str, Any] = {"method": method, "path": path}
        body = action.get("body")
        try:
            url = target_url(self.application_url, path)
            resp = self.session.request(method, url, data=body, timeout=10, allow_redirects=False)
            entry["status"] = resp.status_code
            entry["response"] = resp.text[:1000]
            _log.info("[red] REQUEST %s %s body=%s -> %s\n%s",
                      method, url, body, resp.status_code, resp.text[:500])
        except Exception as e:  # a failed or refused request is an observation, not a crash
            entry["error"] = str(e)
            _log.info("[red] REQUEST %s %s -> ERROR %s", method, path, e)
        self.observations.append(entry)
