"""The same flows as fastapi_app.py, for a synchronous Flask app.

Run from this folder:

    uv run --with flask flask --app flask_app run

``SyncAuthService`` wraps ``AuthService``; the verification and reset services
are async-only, so run them through ``sync_auth.bridge.run(...)``.
"""

from flask import Flask, Response, jsonify, redirect, request
from pydantic import ValidationError
from wiring import (
    auth,
    bearer_token,
    config,
    email_verification,
    is_token_mode,
    native_return,
    native_start,
    native_target,
    outbox,
    password_reset,
    pick_refresh_token,
    security,
    sso_context,
    sso_failure,
    token_body,
)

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
    NativeCodeExchangeRequest,
    ResendVerificationRequest,
    ResetPasswordRequest,
    SetPasswordRequest,
    UserLoginRequest,
    UserRegisterRequest,
    VerifyEmailLinkRequest,
    VerifyEmailRequest,
)
from volve_auth.application.oauth_flow import (
    STATE_COOKIE,
    OAuthState,
    decode_state,
    frontend_redirect,
    new_state,
    nonce_matches,
)
from volve_auth.application.ports import TokenData
from volve_auth.application.request_context import RequestContext
from volve_auth.application.sync import SyncAuthService
from volve_auth.domain.exceptions import AuthBadRequestException, AuthException

app = Flask(__name__)
sync_auth = SyncAuthService(auth)
run = sync_auth.bridge.run


# -- framework glue --------------------------------------------------------


def apply_cookie(response: Response, spec: CookieSpec) -> None:
    samesite = spec.samesite.capitalize()
    if spec.value is None:
        response.delete_cookie(
            spec.key, httponly=spec.httponly, secure=spec.secure, samesite=samesite
        )
        return
    response.set_cookie(
        spec.key,
        spec.value,
        max_age=spec.max_age,
        httponly=spec.httponly,
        secure=spec.secure,
        samesite=samesite,
    )


def request_context() -> RequestContext:
    return RequestContext(
        user_agent=request.headers.get('User-Agent', 'unknown'),
        client_ip=request.remote_addr,
        device_id=request.headers.get('X-Device-Id'),
    )


@app.errorhandler(AuthException)
def auth_error(exc: AuthException):
    return jsonify(message=exc.message, details=exc.details), exc.status_hint


@app.errorhandler(ValidationError)
def invalid_body(exc: ValidationError):
    return jsonify(
        message='Invalid request',
        details=exc.errors(
            include_url=False, include_context=False, include_input=False
        ),
    ), 422


def started(tokens: TokenData) -> Response:
    """Web: refresh token in an HttpOnly cookie. Token mode: in the JSON body."""
    if is_token_mode(request.headers.get('X-Auth-Mode')):
        return jsonify(token_body(tokens))
    response = jsonify(
        access_token=tokens['access_token'], expire_in=tokens['expire_in']
    )
    apply_cookie(
        response,
        refresh_cookie(config, tokens['refresh_token'], tokens['refresh_expire_in']),
    )
    return response


# -- register and verify the email ----------------------------------------


@app.post('/register')
def register():
    body = UserRegisterRequest.model_validate(request.get_json(silent=True))
    user = sync_auth.register(body.email, body.password)
    run(email_verification.send_code(user.email))
    return jsonify(message='Check your inbox for the verification code.'), 201


@app.post('/verify-email')
def verify_email():
    body = VerifyEmailRequest.model_validate(request.get_json(silent=True))
    run(email_verification.verify(body.email, body.code))
    return jsonify(message='Email verified. You can sign in.')


@app.post('/verify-email/link')
def verify_email_link():
    body = VerifyEmailLinkRequest.model_validate(request.get_json(silent=True))
    run(email_verification.verify_link(body.token))
    return jsonify(message='Email verified. You can sign in.')


@app.post('/verify-email/resend')
def resend_verification():
    body = ResendVerificationRequest.model_validate(request.get_json(silent=True))
    run(email_verification.resend(body.email))
    return jsonify(message='If the account needs verifying, a new code was sent.'), 202


# -- sessions --------------------------------------------------------------


@app.post('/login')
def login():
    body = UserLoginRequest.model_validate(request.get_json(silent=True))
    return started(sync_auth.login(body, request_context()))


def submitted_refresh_token() -> str | None:
    body = request.get_json(silent=True)
    return pick_refresh_token(
        auth_mode=request.headers.get('X-Auth-Mode'),
        ajax_header=request.headers.get('X-Requested-With'),
        cookie=request.cookies.get(REFRESH_COOKIE),
        body_token=body.get('refresh_token') if isinstance(body, dict) else None,
    )


@app.post('/refresh')
def refresh():
    token = submitted_refresh_token()
    if not token:
        raise AuthBadRequestException('No refresh token')
    return started(sync_auth.refresh(token, request_context()))


@app.post('/logout')
def logout():
    token = submitted_refresh_token()
    if token:
        sync_auth.logout(token)
    response = Response(status=204)
    apply_cookie(response, clear_refresh_cookie(config))
    return response


# -- forgot / reset password ----------------------------------------------


@app.post('/password/forgot')
def forgot_password():
    body = ForgotPasswordRequest.model_validate(request.get_json(silent=True))
    run(password_reset.request(body.email))
    return jsonify(message='If the account exists, a reset code was sent.'), 202


@app.post('/password/reset')
def reset_password():
    body = ResetPasswordRequest.model_validate(request.get_json(silent=True))
    if body.token:
        run(password_reset.reset_with_link(body.token, body.new_password))
    else:
        assert body.email and body.code  # guaranteed by the request model
        run(password_reset.reset(body.email, body.code, body.new_password))
    return jsonify(message='Password changed. Sign in with the new one.')


def signed_in_user():
    return run(
        security.authenticate(bearer_token(request.headers.get('Authorization')))
    )


@app.post('/password/set/request')
def request_password_code():
    """A signed-in account asks for a code to set or replace its password.

    An account created through SSO has no password, so there is no "current
    password" to ask for: owning the mailbox is the proof.
    """
    user = signed_in_user()
    run(password_reset.request_for_account(user.id))
    return jsonify(message='A code was sent to your email.'), 202


@app.post('/password/set')
def set_password():
    data = SetPasswordRequest.model_validate(request.get_json(silent=True))
    user = signed_in_user()
    context = request_context()
    run(
        password_reset.set_password_with_code(
            user.id, data.code, data.new_password, context.user_agent, context.device_id
        )
    )
    # This device stays signed in, but its access token was retired with the
    # password change: call POST /refresh to get a new one.
    return jsonify(message='Password set. Other devices were signed out.')


# -- SSO -------------------------------------------------------------------


@app.get('/oauth/<provider>/start')
def oauth_start(provider: str):
    # A native app also sends redirect_uri and its PKCE code_challenge.
    state = new_state(
        request.headers.get('X-Device-Id'),
        *native_start(
            config, request.args.get('redirect_uri'), request.args.get('code_challenge')
        ),
    )
    response = redirect(auth.begin_oauth(provider, state))
    apply_cookie(response, oauth_state_cookie(config, state.nonce))
    return response


@app.get('/oauth/<provider>/callback')
def oauth_callback(provider: str):
    decoded = decode_state(request.args.get('state', ''))
    if decoded is None or not nonce_matches(decoded, request.cookies.get(STATE_COOKIE)):
        raise AuthBadRequestException('Invalid OAuth state')

    code = request.args.get('code')
    if decoded.is_native:
        return native_oauth_callback(provider, decoded, code, request.args.get('error'))

    assert config.frontend_url
    if request.args.get('error') or not code:
        # Cancelled or refused at the provider: back to your frontend.
        cancelled = redirect(
            frontend_redirect(
                config.frontend_url, config.oauth_frontend_path, status='cancelled'
            )
        )
        apply_cookie(cancelled, clear_oauth_state_cookie())
        return cancelled

    try:
        tokens = sync_auth.oauth_callback(
            provider, code, sso_context(request_context(), decoded)
        )
    except AuthException:
        raise
    except Exception as exc:
        raise sso_failure(exc) from exc

    # Back to your frontend, which then calls POST /refresh (HttpOnly cookie).
    response = redirect(
        frontend_redirect(config.frontend_url, config.oauth_frontend_path, status='ok')
    )
    apply_cookie(
        response,
        refresh_cookie(config, tokens['refresh_token'], tokens['refresh_expire_in']),
    )
    apply_cookie(response, clear_oauth_state_cookie())
    return response


def native_oauth_callback(
    provider: str, decoded: OAuthState, code: str | None, error: str | None
):
    """A native app's sign-in: send the system browser back to the app with a
    one-time code. No token is ever put in a URL."""
    target = native_target(config, decoded)
    if error or not code:
        result = native_return(target, error='cancelled')
    else:
        assert decoded.code_challenge
        try:
            exchange = sync_auth.oauth_native_callback(
                provider, code, decoded.code_challenge
            )
        except AuthException:
            raise
        except Exception as exc:
            raise sso_failure(exc) from exc
        result = native_return(target, code=exchange)
    response = redirect(result)
    apply_cookie(response, clear_oauth_state_cookie())
    return response


@app.post('/oauth/exchange')
def oauth_exchange():
    """The native app trades its one-time code and PKCE verifier for tokens.

    Tokens come back in the body, like token mode. Rate-limit this route.
    """
    data = NativeCodeExchangeRequest.model_validate(request.get_json(silent=True))
    tokens = sync_auth.exchange_native_code(
        data.code, data.code_verifier, request_context()
    )
    return jsonify(token_body(tokens))


# -- DEV ONLY: delete this route in production --------------------------------


@app.get('/_dev/outbox')
def dev_outbox():
    """Emails the mock "sent", so you can read the code while testing."""
    return jsonify(
        [{'to': to, 'subject': s, 'html': html} for to, s, html in outbox.sent]
    )
