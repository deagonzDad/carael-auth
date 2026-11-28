"""Zero-dependency HTTP end-to-end tests using Python's stdlib server and client.

Exercises the full HTTP wire contract (JSON payloads, status codes, Bearer auth,
HttpOnly refresh cookies, CSRF header guard, token mode, password reset, and
OAuth state-cookie redirects) without attaching any web framework dependency.
"""

from __future__ import annotations

import importlib.util
import json
import re
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator
from http.cookiejar import CookieJar
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from volve_auth.application.cookies import (
    REFRESH_COOKIE,
    CookieSpec,
    clear_oauth_state_cookie,
    clear_refresh_cookie,
    oauth_state_cookie,
    refresh_cookie,
)
from volve_auth.application.dtos import (
    ForgotPasswordRequest,
    ResetPasswordRequest,
    UserLoginRequest,
    UserRegisterRequest,
    VerifyEmailRequest,
)
from volve_auth.application.oauth_flow import (
    STATE_COOKIE,
    decode_state,
    frontend_redirect,
    new_state,
    nonce_matches,
)
from volve_auth.application.request_context import RequestContext
from volve_auth.application.sync import SyncAuthService
from volve_auth.domain.exceptions import AuthBadRequestException, AuthException

WIRING_PATH = Path(__file__).resolve().parent.parent / 'examples' / 'wiring.py'
PASSWORD = 'correct horse battery'


def _load_wiring() -> Any:
    spec = importlib.util.spec_from_file_location('e2e_example_wiring', WIRING_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _format_cookie(spec: CookieSpec) -> str:
    cookie: SimpleCookie = SimpleCookie()
    cookie[spec.key] = '' if spec.value is None else spec.value
    morsel = cookie[spec.key]
    morsel['path'] = '/'
    morsel['max-age'] = str(0 if spec.value is None else (spec.max_age or 0))
    morsel['samesite'] = spec.samesite.capitalize()
    if spec.httponly:
        morsel['httponly'] = True
    if spec.secure:
        morsel['secure'] = True
    return morsel.OutputString()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


class _HttpClient:
    def __init__(self, base_url: str) -> None:
        self.base_url = base_url
        self.jar = CookieJar()
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(self.jar),
            _NoRedirect(),
        )

    def request(
        self,
        method: str,
        path: str,
        *,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        req_headers = dict(headers or {})
        data: bytes | None = None
        if body is not None:
            data = json.dumps(body).encode('utf-8')
            req_headers.setdefault('Content-Type', 'application/json')
        req = urllib.request.Request(
            f'{self.base_url}{path}',
            data=data,
            headers=req_headers,
            method=method,
        )
        try:
            with self._opener.open(req) as resp:
                raw = resp.read().decode('utf-8')
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                return resp.status, resp_headers, json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode('utf-8')
            resp_headers = {k.lower(): v for k, v in exc.headers.items()}
            payload = json.loads(raw) if raw else {}
            return exc.code, resp_headers, payload

    def cookie_value(self, name: str) -> str | None:
        for cookie in self.jar:
            if cookie.name == name:
                return cookie.value
        return None


def _make_handler(wiring_mod: Any, mock: Any) -> type[BaseHTTPRequestHandler]:
    sync_auth = SyncAuthService(mock.auth)
    run = sync_auth.bridge.run

    class AuthE2EHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _context(self) -> RequestContext:
            return RequestContext(
                user_agent=self.headers.get('User-Agent', 'e2e-client'),
                client_ip=self.client_address[0],
                device_id=self.headers.get('X-Device-Id'),
            )

        def _cookies(self) -> dict[str, str]:
            parsed: SimpleCookie = SimpleCookie()
            raw = self.headers.get('Cookie')
            if raw:
                parsed.load(raw)
            return {k: v.value for k, v in parsed.items()}

        def _json_body(self) -> dict[str, Any]:
            length = int(self.headers.get('Content-Length', '0'))
            if not length:
                return {}
            return json.loads(self.rfile.read(length).decode('utf-8'))

        def _send_json(
            self,
            status: int,
            payload: dict[str, Any],
            cookies: list[CookieSpec] | None = None,
        ) -> None:
            encoded = json.dumps(payload).encode('utf-8')
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(encoded)))
            for spec in cookies or ():
                self.send_header('Set-Cookie', _format_cookie(spec))
            self.end_headers()
            self.wfile.write(encoded)

        def _send_redirect(
            self,
            location: str,
            cookies: list[CookieSpec] | None = None,
        ) -> None:
            self.send_response(302)
            self.send_header('Location', location)
            self.send_header('Content-Length', '0')
            for spec in cookies or ():
                self.send_header('Set-Cookie', _format_cookie(spec))
            self.end_headers()

        def _dispatch(self, method: str) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            query = urllib.parse.parse_qs(parsed.query)
            cookies = self._cookies()
            try:
                if method == 'POST' and path == '/register':
                    raw_body = self._json_body()
                    req = UserRegisterRequest.model_validate(raw_body)
                    user = sync_auth.register(
                        req.email, req.password, raw_body.get('name')
                    )
                    run(mock.email_verification.send_code(req.email))
                    self._send_json(
                        201,
                        {
                            'id': str(user.id),
                            'email': user.email,
                            'name': user.full_name,
                        },
                    )
                    return

                if method == 'POST' and path == '/verify-email':
                    req = VerifyEmailRequest.model_validate(self._json_body())
                    run(mock.email_verification.verify(req.email, req.code))
                    self._send_json(200, {'verified': True})
                    return

                if method == 'POST' and path == '/login':
                    req = UserLoginRequest.model_validate(self._json_body())
                    tokens = sync_auth.login(req, self._context())
                    if wiring_mod.is_token_mode(self.headers.get('X-Auth-Mode')):
                        self._send_json(200, wiring_mod.token_body(tokens))
                    else:
                        self._send_json(
                            200,
                            {
                                'access_token': tokens['access_token'],
                                'expire_in': tokens['expire_in'],
                            },
                            cookies=[
                                refresh_cookie(
                                    mock.config,
                                    tokens['refresh_token'],
                                    tokens['refresh_expire_in'],
                                )
                            ],
                        )
                    return

                if method == 'GET' and path == '/me':
                    token = wiring_mod.bearer_token(self.headers.get('Authorization'))
                    user = run(mock.security.authenticate(token))
                    self._send_json(
                        200,
                        {
                            'id': str(user.id),
                            'email': user.email,
                            'name': user.full_name,
                        },
                    )
                    return

                if method == 'POST' and path == '/refresh':
                    body = self._json_body()
                    raw_refresh = wiring_mod.pick_refresh_token(
                        auth_mode=self.headers.get('X-Auth-Mode'),
                        ajax_header=self.headers.get('X-Requested-With'),
                        cookie=cookies.get(REFRESH_COOKIE),
                        body_token=body.get('refresh_token'),
                    )
                    if not raw_refresh:
                        raise AuthBadRequestException('Missing refresh token')
                    tokens = sync_auth.refresh(raw_refresh, self._context())
                    if wiring_mod.is_token_mode(self.headers.get('X-Auth-Mode')):
                        self._send_json(200, wiring_mod.token_body(tokens))
                    else:
                        self._send_json(
                            200,
                            {
                                'access_token': tokens['access_token'],
                                'expire_in': tokens['expire_in'],
                            },
                            cookies=[
                                refresh_cookie(
                                    mock.config,
                                    tokens['refresh_token'],
                                    tokens['refresh_expire_in'],
                                )
                            ],
                        )
                    return

                if method == 'POST' and path == '/logout':
                    body = self._json_body()
                    raw_refresh = wiring_mod.pick_refresh_token(
                        auth_mode=self.headers.get('X-Auth-Mode'),
                        ajax_header=self.headers.get('X-Requested-With'),
                        cookie=cookies.get(REFRESH_COOKIE),
                        body_token=body.get('refresh_token'),
                    )
                    if raw_refresh:
                        sync_auth.logout(raw_refresh)
                    out_cookies = (
                        []
                        if wiring_mod.is_token_mode(self.headers.get('X-Auth-Mode'))
                        else [clear_refresh_cookie(mock.config)]
                    )
                    self._send_json(200, {'logged_out': True}, cookies=out_cookies)
                    return

                if method == 'POST' and path == '/password/forgot':
                    req = ForgotPasswordRequest.model_validate(self._json_body())
                    run(mock.password_reset.request(req.email))
                    self._send_json(202, {'sent': True})
                    return

                if method == 'POST' and path == '/password/reset':
                    req = ResetPasswordRequest.model_validate(self._json_body())
                    assert req.email is not None and req.code is not None
                    run(
                        mock.password_reset.reset(req.email, req.code, req.new_password)
                    )
                    self._send_json(200, {'reset': True})
                    return

                if (
                    method == 'GET'
                    and path.startswith('/oauth/')
                    and path.endswith('/start')
                ):
                    provider = path.split('/')[2]
                    state = new_state(self.headers.get('X-Device-Id'))
                    consent_url = mock.auth.begin_oauth(provider, state)
                    self._send_redirect(
                        consent_url,
                        cookies=[oauth_state_cookie(mock.config, state.nonce)],
                    )
                    return

                if (
                    method == 'GET'
                    and path.startswith('/oauth/')
                    and path.endswith('/callback')
                ):
                    provider = path.split('/')[2]
                    code = (query.get('code') or [None])[0]
                    raw_state = (query.get('state') or [''])[0]
                    decoded = decode_state(raw_state)
                    if decoded is None or not nonce_matches(
                        decoded, cookies.get(STATE_COOKIE)
                    ):
                        raise AuthBadRequestException('OAuth state cookie mismatch')
                    if not code:
                        raise AuthBadRequestException('Missing code')
                    tokens = sync_auth.oauth_callback(
                        provider,
                        code,
                        wiring_mod.sso_context(self._context(), decoded),
                    )
                    self._send_redirect(
                        frontend_redirect(
                            mock.config.frontend_url,
                            mock.config.oauth_frontend_path,
                            status='ok',
                        ),
                        cookies=[
                            clear_oauth_state_cookie(),
                            refresh_cookie(
                                mock.config,
                                tokens['refresh_token'],
                                tokens['refresh_expire_in'],
                            ),
                        ],
                    )
                    return

                self._send_json(404, {'message': 'Not found'})
            except AuthException as exc:
                self._send_json(
                    exc.status_hint, {'message': exc.message, 'details': exc.details}
                )

        def do_GET(self) -> None:
            self._dispatch('GET')

        def do_POST(self) -> None:
            self._dispatch('POST')

    return AuthE2EHandler


@pytest.fixture
def e2e() -> Iterator[tuple[_HttpClient, Any]]:
    wiring_mod = _load_wiring()
    mock = wiring_mod.build()
    server = ThreadingHTTPServer(('127.0.0.1', 0), _make_handler(wiring_mod, mock))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    try:
        yield _HttpClient(f'http://{host}:{port}'), mock
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _code_from(mock: Any, subject: str) -> str:
    html = next(body for _, subj, body in reversed(mock.outbox.sent) if subj == subject)
    match = re.search(r'>(\d{6})<', html)
    assert match is not None
    return match.group(1)


def test_http_e2e_cookie_lifecycle_and_csrf_guard(e2e: tuple[_HttpClient, Any]) -> None:
    client, mock = e2e

    status, _, body = client.request(
        'POST',
        '/register',
        body={'email': 'ada@example.com', 'password': PASSWORD, 'name': 'Ada'},
    )
    assert status == 201
    assert body['email'] == 'ada@example.com'

    # Unverified account cannot sign in.
    status, _, _ = client.request(
        'POST', '/login', body={'email': 'ada@example.com', 'password': PASSWORD}
    )
    assert status == 403

    # Verify with emailed OTP code.
    code = _code_from(mock, 'Your verification code')
    status, _, _ = client.request(
        'POST', '/verify-email', body={'email': 'ada@example.com', 'code': code}
    )
    assert status == 200

    # Sign in (cookie mode): access token in body, refresh token in HttpOnly cookie.
    status, headers, body = client.request(
        'POST', '/login', body={'email': 'ada@example.com', 'password': PASSWORD}
    )
    assert status == 200
    assert 'refresh_token' not in body
    assert 'httponly' in headers['set-cookie'].lower()
    first_cookie = client.cookie_value(REFRESH_COOKIE)
    assert first_cookie

    # Protected route requires a valid Bearer token.
    status, _, _ = client.request('GET', '/me')
    assert status == 401
    status, _, me = client.request(
        'GET', '/me', headers={'Authorization': f'Bearer {body["access_token"]}'}
    )
    assert status == 200
    assert me['email'] == 'ada@example.com'

    # Refresh without CSRF header is refused; with it, cookie rotates.
    status, _, _ = client.request('POST', '/refresh')
    assert status == 403
    status, _, renewed = client.request(
        'POST', '/refresh', headers={'X-Requested-With': 'XMLHttpRequest'}
    )
    assert status == 200
    assert renewed['access_token']
    assert client.cookie_value(REFRESH_COOKIE) != first_cookie

    # Logout revokes session and clears refresh cookie.
    status, _, _ = client.request(
        'POST', '/logout', headers={'X-Requested-With': 'XMLHttpRequest'}
    )
    assert status == 200
    assert client.cookie_value(REFRESH_COOKIE) is None

    status, _, _ = client.request(
        'POST', '/refresh', headers={'X-Requested-With': 'XMLHttpRequest'}
    )
    assert status == 400


def test_http_e2e_token_mode_and_password_reset(e2e: tuple[_HttpClient, Any]) -> None:
    client, mock = e2e

    client.request(
        'POST',
        '/register',
        body={'email': 'bo@example.com', 'password': PASSWORD, 'name': 'Bo'},
    )
    code = _code_from(mock, 'Your verification code')
    client.request(
        'POST', '/verify-email', body={'email': 'bo@example.com', 'code': code}
    )

    # Native / mobile token mode returns both tokens in JSON and sets no cookie.
    status, headers, tokens = client.request(
        'POST',
        '/login',
        body={'email': 'bo@example.com', 'password': PASSWORD},
        headers={'X-Auth-Mode': 'token'},
    )
    assert status == 200
    assert 'set-cookie' not in headers
    assert tokens['access_token'] and tokens['refresh_token']

    status, _, renewed = client.request(
        'POST',
        '/refresh',
        body={'refresh_token': tokens['refresh_token']},
        headers={'X-Auth-Mode': 'token'},
    )
    assert status == 200
    assert renewed['refresh_token'] != tokens['refresh_token']

    # Forgot + reset password over HTTP.
    status, _, _ = client.request(
        'POST', '/password/forgot', body={'email': 'bo@example.com'}
    )
    assert status == 202
    reset_code = _code_from(mock, 'Reset your password')
    new_password = 'a-brand-new-password-42'
    status, _, _ = client.request(
        'POST',
        '/password/reset',
        body={
            'email': 'bo@example.com',
            'code': reset_code,
            'new_password': new_password,
        },
    )
    assert status == 200

    # Old password fails, new password succeeds.
    status, _, _ = client.request(
        'POST',
        '/login',
        body={'email': 'bo@example.com', 'password': PASSWORD},
        headers={'X-Auth-Mode': 'token'},
    )
    assert status == 401
    status, _, _ = client.request(
        'POST',
        '/login',
        body={'email': 'bo@example.com', 'password': new_password},
        headers={'X-Auth-Mode': 'token'},
    )
    assert status == 200


def test_http_e2e_oauth_state_cookie_and_callback(e2e: tuple[_HttpClient, Any]) -> None:
    client, _ = e2e

    # Start OAuth sets state cookie and redirects to provider consent URL.
    status, headers, _ = client.request('GET', '/oauth/github/start')
    assert status == 302
    assert client.cookie_value(STATE_COOKIE)
    location = headers['location']
    state = urllib.parse.parse_qs(urllib.parse.urlsplit(location).query)['state'][0]

    # Callback validates state cookie, sets refresh cookie, redirects to frontend.
    status, headers, _ = client.request(
        'GET',
        f'/oauth/github/callback?code=demo-code&state={urllib.parse.quote(state)}',
    )
    assert status == 302
    assert headers['location'].startswith('http://localhost:3000')
    assert client.cookie_value(STATE_COOKIE) is None
    assert client.cookie_value(REFRESH_COOKIE)

    # Frontend exchanges the refresh cookie for an access token and calls /me.
    status, _, tokens = client.request(
        'POST', '/refresh', headers={'X-Requested-With': 'XMLHttpRequest'}
    )
    assert status == 200
    status, _, me = client.request(
        'GET', '/me', headers={'Authorization': f'Bearer {tokens["access_token"]}'}
    )
    assert status == 200
    assert me['email'] == 'octocat@example.com'
