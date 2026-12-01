"""Fetch public HTTPS artifacts into quarantine with SSRF and size controls.

Redirect destinations are revalidated before following them. All resolved
addresses must be globally routable; private, reserved, loopback, link-local,
multicast and unspecified destinations are rejected.
"""
import ipaddress
import socket
import urllib.parse
import urllib.request
from urllib.error import URLError

MAX_SIZE_BYTES = 50 * 1024 * 1024
TIMEOUT_SECONDS = 30


class DownloadError(Exception):
    pass


class ArtifactTooLargeError(DownloadError):
    pass


class SSRFBlockedError(DownloadError):
    pass


def _check_ssrf(url: str) -> None:
    """Require HTTPS and reject any hostname resolving to a non-global IP."""
    parsed = urllib.parse.urlsplit(url)
    hostname = parsed.hostname

    if parsed.scheme.lower() != "https" or not hostname:
        raise SSRFBlockedError("Only absolute HTTPS artifact URLs are allowed")
    if parsed.username or parsed.password:
        raise SSRFBlockedError("Embedded URL credentials are not allowed")
    if parsed.port not in (None, 443):
        raise SSRFBlockedError("Artifact URLs must use HTTPS port 443")

    if hostname.lower() in {"localhost", "localhost.localdomain", "ip6-localhost"}:
        raise SSRFBlockedError("Localhost destinations are not allowed")

    try:
        results = socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise DownloadError("Artifact hostname could not be resolved") from exc

    if not results:
        raise DownloadError("Artifact hostname resolved to no addresses")

    for result in results:
        try:
            address = ipaddress.ip_address(result[4][0])
        except ValueError as exc:
            raise DownloadError("DNS returned an invalid address") from exc
        if not address.is_global:
            raise SSRFBlockedError(
                "Artifact host resolves to a private or reserved network address"
            )


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Revalidate every redirect target before urllib follows it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _check_ssrf(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(source_url: str) -> bytes:
    """Download bounded artifact bytes from an approved public HTTPS URL."""
    _check_ssrf(source_url)
    opener = urllib.request.build_opener(_SafeRedirectHandler())

    try:
        with opener.open(source_url, timeout=TIMEOUT_SECONDS) as response:
            content_length = response.headers.get("Content-Length")
            if content_length:
                try:
                    declared_size = int(content_length)
                except ValueError as exc:
                    raise DownloadError("Artifact server returned an invalid Content-Length") from exc
                if declared_size < 0 or declared_size > MAX_SIZE_BYTES:
                    raise ArtifactTooLargeError(
                        f"Artifact exceeds the {MAX_SIZE_BYTES}-byte size limit"
                    )

            data = response.read(MAX_SIZE_BYTES + 1)
            if len(data) > MAX_SIZE_BYTES:
                raise ArtifactTooLargeError(
                    f"Artifact exceeds the {MAX_SIZE_BYTES}-byte size limit"
                )
            return data
    except (ArtifactTooLargeError, SSRFBlockedError, DownloadError):
        raise
    except URLError as exc:
        raise DownloadError("Artifact download failed") from exc
    except TimeoutError as exc:
        raise DownloadError("Artifact download timed out") from exc
    except Exception as exc:
        raise DownloadError("Unexpected artifact download failure") from exc
