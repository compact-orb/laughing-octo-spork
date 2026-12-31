"""OAuth2 ADC access-token caching and single-flight refresh coalescing."""

from __future__ import annotations

import http.client
import json
import math
import socket
import threading
import time
import urllib.parse
from dataclasses import dataclass
from typing import Callable, NoReturn

from .config import BrokerError, ColabAdcConfig
from .http_transport import (
    close_quietly,
    open_connection,
    read_bounded,
    scrub_error_body,
)
from .scrub import SecretScrubber

__all__ = [
    "AdcTokenCache",
    "MAX_TOKEN_RESPONSE_BYTES",
    "OAUTH_TOKEN_URL",
    "TOKEN_SKEW_S",
]

OAUTH_TOKEN_URL = "https://oauth2.googleapis.com/token"
TOKEN_SKEW_S = 300.0
MAX_TOKEN_RESPONSE_BYTES = 65536


@dataclass
class _RefreshFlight:
    """In-flight OAuth2 refresh outcome shared with coalesced waiters."""

    event: threading.Event
    token: str | None = None
    error_class: str | None = None
    error_message: str | None = None
    http_status: int | None = None


def _parse_adc_token_response(raw: bytes) -> tuple[str, float]:
    try:
        data = json.loads(raw.decode("utf-8"))
    except (
        UnicodeDecodeError,
        json.JSONDecodeError,
        ValueError,
        RecursionError,
    ) as exc:
        raise BrokerError(
            "auth_error",
            f"bad ADC token JSON (re-authenticate colab_adc.json): {exc}",
        ) from exc
    if not isinstance(data, dict):
        raise BrokerError(
            "auth_error",
            "ADC token response must be a JSON object "
            "(re-authenticate colab_adc.json)",
        )
    token = data.get("access_token")
    if not isinstance(token, str) or not token:
        raise BrokerError(
            "auth_error",
            "ADC response missing access_token "
            "(re-authenticate colab_adc.json)",
        )
    raw_expires = data.get("expires_in", 3600)
    if (
        isinstance(raw_expires, bool)
        or not isinstance(raw_expires, (int, float))
        or not math.isfinite(raw_expires)
        or not (1 <= raw_expires <= 86400)
    ):
        raise BrokerError(
            "auth_error",
            "ADC response has invalid expires_in "
            "(re-authenticate colab_adc.json)",
        )
    return token, float(raw_expires)


def _await_refresh_flight(flight: _RefreshFlight) -> str:
    flight.event.wait()
    if flight.token is not None:
        return flight.token
    raise BrokerError(
        flight.error_class or "auth_error",
        flight.error_message or "ADC refresh failed",
        flight.http_status,
    )


class AdcTokenCache:
    """Thread-safe OAuth2 ADC token cache with single-flight refresh."""

    def __init__(
        self,
        adc: ColabAdcConfig,
        scrubber: SecretScrubber,
        *,
        token_url: str = OAUTH_TOKEN_URL,
        clock: Callable[[], float] = time.monotonic,
        is_closed: Callable[[], bool] | None = None,
        register_active_conn: (
            Callable[[http.client.HTTPConnection], None] | None
        ) = None,
        discard_conn: (
            Callable[[http.client.HTTPConnection], None] | None
        ) = None,
    ) -> None:
        self._adc = adc
        self._scrubber = scrubber
        scrubber.register_static_secret(adc.client_secret)
        scrubber.register_static_secret(adc.refresh_token)
        self._token_url = token_url
        self._clock = clock
        self._is_closed = is_closed
        self._register_active_conn = register_active_conn
        self._discard_conn = discard_conn
        self._token_lock = threading.Lock()
        self._refresh_flight: _RefreshFlight | None = None
        self._access_token: str = ""
        self._expires_at: float = 0.0

    def _open_tracked_token_conn(
        self,
    ) -> tuple[http.client.HTTPConnection, str]:
        if self._is_closed is not None and self._is_closed():
            raise BrokerError("server_shutdown", "broker shutting down")
        conn, path = open_connection(
            self._token_url, 30, scheme_error_class="auth_error"
        )
        if self._register_active_conn is not None:
            self._register_active_conn(conn)
        return conn, path

    def _discard_and_close_conn(
        self,
        conn: http.client.HTTPConnection,
        resp: http.client.HTTPResponse | None = None,
    ) -> None:
        if resp is not None:
            try:
                resp.close()
            except OSError:
                pass
        if self._discard_conn is not None:
            self._discard_conn(conn)
        close_quietly(conn)

    def _raise_adc_http_error(self, status: int, raw: bytes) -> NoReturn:
        err_body = scrub_error_body(
            raw.decode("utf-8", errors="replace").strip(), self._scrubber
        )
        detail = (
            f"HTTP {status}: {err_body}" if err_body else f"HTTP {status}"
        )
        if status in (400, 401, 403):
            msg = (
                f"ADC refresh failed (re-authenticate colab_adc.json): "
                f"{detail}"
            )
        elif status == 429:
            msg = f"ADC refresh rate limited (retry later): {detail}"
        elif 500 <= status < 600:
            msg = (
                f"ADC refresh upstream error (transient outage; retry): "
                f"{detail}"
            )
        else:
            msg = f"ADC refresh failed: {detail}"
        raise BrokerError("auth_error", msg, status)

    def _fetch_access_token(self) -> tuple[str, float]:
        body = urllib.parse.urlencode(
            {
                "client_id": self._adc.client_id,
                "client_secret": self._adc.client_secret,
                "grant_type": "refresh_token",
                "refresh_token": self._adc.refresh_token,
            }
        ).encode("utf-8")
        conn, path = self._open_tracked_token_conn()
        resp: http.client.HTTPResponse | None = None
        try:
            conn.request(
                "POST",
                path,
                body=body,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            resp = conn.getresponse()
            raw = read_bounded(resp, MAX_TOKEN_RESPONSE_BYTES, "ADC token")
            status = resp.status
        except BrokerError as exc:
            raise BrokerError(
                "auth_error", exc.message, exc.http_status
            ) from exc
        except (
            socket.timeout,
            TimeoutError,
            OSError,
            http.client.HTTPException,
        ) as exc:
            msg = self._scrubber.scrub_text(str(exc))
            if isinstance(exc, (socket.timeout, TimeoutError)):
                err_msg = f"ADC refresh timed out: {msg}"
            else:
                err_msg = f"ADC refresh transport error: {msg}"
            raise BrokerError("auth_error", err_msg) from exc
        finally:
            self._discard_and_close_conn(conn, resp)
        if status != 200:
            self._raise_adc_http_error(status, raw)
        return _parse_adc_token_response(raw)

    def invalidate_access_token(self, failed_token: str) -> None:
        """Compare-and-swap clear cached token if it matches failed_token."""
        with self._token_lock:
            if self._access_token == failed_token:
                self._access_token = ""
                self._expires_at = 0.0

    def _begin_token_fetch(
        self,
    ) -> tuple[str | None, _RefreshFlight | None, bool]:
        if self._is_closed is not None and self._is_closed():
            raise BrokerError("server_shutdown", "broker shutting down")
        with self._token_lock:
            now = self._clock()
            if (
                self._access_token
                and now < (self._expires_at - TOKEN_SKEW_S)
            ):
                return self._access_token, None, False
            if self._refresh_flight is not None:
                return None, self._refresh_flight, False
            flight = _RefreshFlight(event=threading.Event())
            self._refresh_flight = flight
            return None, flight, True

    def get_access_token(self) -> str:
        """Return a valid cached OAuth2 access token or refresh once."""
        cached, flight, is_leader = self._begin_token_fetch()
        if cached is not None:
            return cached
        assert flight is not None
        if not is_leader:
            return _await_refresh_flight(flight)
        try:
            token, expires_in = self._fetch_access_token()
            # Register the secret before publishing so no waiter can log it
            # unredacted.
            self._scrubber.register_secret(token)
            with self._token_lock:
                self._access_token = token
                self._expires_at = self._clock() + expires_in
            flight.token = token
            return token
        except BrokerError as exc:
            flight.error_class = exc.error_class
            flight.error_message = exc.message
            flight.http_status = exc.http_status
            raise
        except Exception as exc:
            msg = self._scrubber.scrub_text(str(exc))
            flight.error_class = "auth_error"
            flight.error_message = f"ADC refresh failed: {msg}"
            raise
        finally:
            # Clear _refresh_flight under _token_lock before waking waiters so
            # subsequent callers cannot rejoin a completed flight.
            with self._token_lock:
                if self._refresh_flight is flight:
                    self._refresh_flight = None
            flight.event.set()
