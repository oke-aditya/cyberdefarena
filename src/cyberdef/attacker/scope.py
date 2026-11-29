import os
import stat
from contextlib import ExitStack
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit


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


def read_repo_file(root: Path, relative: Path, limit: int) -> str:
    """Read a regular file without following links, including in parent directories."""
    if relative.is_absolute() or not relative.parts or ".." in relative.parts:
        raise ValueError("Expected a path inside the selected source directory")
    if os.open not in os.supports_dir_fd or not hasattr(os, "O_NOFOLLOW"):
        raise OSError("Platform cannot open source paths without following links")
    flags = os.O_RDONLY | os.O_NOFOLLOW
    with ExitStack() as opened:
        parent = os.open(root, flags | os.O_DIRECTORY)
        opened.callback(os.close, parent)
        for part in relative.parts[:-1]:
            parent = os.open(part, flags | os.O_DIRECTORY, dir_fd=parent)
            opened.callback(os.close, parent)
        fd = os.open(relative.name, flags | os.O_NONBLOCK, dir_fd=parent)
        opened.callback(os.close, fd)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("Expected a regular source file")
        with open(fd, errors="replace", closefd=False) as stream:
            return stream.read(limit)
