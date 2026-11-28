"""Reference integration: every auth flow over FastAPI.

Run from this folder:

    uv run --with fastapi --with uvicorn uvicorn fastapi_app:app --reload

Flows: register, email verification (code or link), login, refresh, logout,
forgot/reset password and SSO. See README.md in this folder for a curl tour.
"""

from typing import Annotated

from fastapi import Depends, FastAPI, Header, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse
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
    TokenRefreshRequest,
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
from volve_auth.domain.exceptions import AuthBadRequestException, AuthException

app = FastAPI()


# -- framework glue --------------------------------------------------------


def apply_cookie(response: Response, spec: CookieSpec) -> None:
    if spec.value is None:
        response.delete_cookie(
            spec.key,
            httponly=spec.httponly,
            secure=spec.secure,
            samesite=spec.samesite,
        )
        return
    response.set_cookie(
        spec.key,
        spec.value,
        max_age=spec.max_age,
        httponly=spec.httponly,
        secure=spec.secure,
        samesite=spec.samesite,
    )


def request_context(
    request: Request,
    user_agent: Annotated[str, Header()] = 'unknown',
    x_device_id: Annotated[str | None, Header()] = None,
) -> RequestContext:
    client = request.client.host if request.client else None
    return RequestContext(
        user_agent=user_agent, client_ip=client, device_id=x_device_id
    )


Context = Annotated[RequestContext, Depends(request_context)]


@app.exception_handler(AuthException)
async def auth_error(_: Request, exc: AuthException) -> JSONResponse:
    return JSONResponse(
        {'message': exc.message, 'details': exc.details}, status_code=exc.status_hint
    )


def start_response(
    response: Response, tokens: TokenData, auth_mode: str | None
) -> dict[str, str | int]:
    """Web: refresh token in an HttpOnly cookie. Token mode: in the JSON body."""
    if is_token_mode(auth_mode):
        return token_body(tokens)
    apply_cookie(
        response,
        refresh_cookie(config, tokens['refresh_token'], tokens['refresh_expire_in']),
    )
    return {'access_token': tokens['access_token'], 'expire_in': tokens['expire_in']}


# -- register and verify the email ----------------------------------------


@app.post('/register', status_code=201)
async def register(body: UserRegisterRequest) -> dict[str, str]:
    user = await auth.register(body.email, body.password)
    # Registration does not sign anyone in: the address must be proven first.
    await email_verification.send_code(user.email)
    return {'message': 'Check your inbox for the verification code.'}


@app.post('/verify-email')
async def verify_email(body: VerifyEmailRequest) -> dict[str, str]:
    """The user typed the six-digit code."""
    await email_verification.verify(body.email, body.code)
    return {'message': 'Email verified. You can sign in.'}


@app.post('/verify-email/link')
async def verify_email_link(body: VerifyEmailLinkRequest) -> dict[str, str]:
    """The user clicked the mailed button; your frontend page posts its token."""
    await email_verification.verify_link(body.token)
    return {'message': 'Email verified. You can sign in.'}


@app.post('/verify-email/resend', status_code=202)
async def resend_verification(body: ResendVerificationRequest) -> dict[str, str]:
    # Same answer for unknown, verified and throttled addresses on purpose.
    await email_verification.resend(body.email)
    return {'message': 'If the account needs verifying, a new code was sent.'}


# -- sessions --------------------------------------------------------------


@app.post('/login')
async def login(
    body: UserLoginRequest,
    response: Response,
    context: Context,
    x_auth_mode: Annotated[str | None, Header()] = None,
) -> dict[str, str | int]:
    return start_response(response, await auth.login(body, context), x_auth_mode)


@app.post('/refresh')
async def refresh(
    request: Request,
    response: Response,
    context: Context,
    body: TokenRefreshRequest | None = None,
    x_requested_with: Annotated[str | None, Header()] = None,
    x_auth_mode: Annotated[str | None, Header()] = None,
) -> dict[str, str | int]:
    token = pick_refresh_token(
        auth_mode=x_auth_mode,
        ajax_header=x_requested_with,
        cookie=request.cookies.get(REFRESH_COOKIE),
        body_token=body.refresh_token if body else None,
    )
    if not token:
        raise AuthBadRequestException('No refresh token')
    return start_response(response, await auth.refresh(token, context), x_auth_mode)


@app.post('/logout', status_code=204)
async def logout(
    request: Request,
    response: Response,
    body: TokenRefreshRequest | None = None,
    x_requested_with: Annotated[str | None, Header()] = None,
    x_auth_mode: Annotated[str | None, Header()] = None,
) -> None:
    token = pick_refresh_token(
        auth_mode=x_auth_mode,
        ajax_header=x_requested_with,
        cookie=request.cookies.get(REFRESH_COOKIE),
        body_token=body.refresh_token if body else None,
    )
    if token:
        await auth.logout(token)
    apply_cookie(response, clear_refresh_cookie(config))


# -- forgot / reset password ----------------------------------------------


@app.post('/password/forgot', status_code=202)
async def forgot_password(body: ForgotPasswordRequest) -> dict[str, str]:
    await password_reset.request(body.email)
    return {'message': 'If the account exists, a reset code was sent.'}


@app.post('/password/reset')
async def reset_password(body: ResetPasswordRequest) -> dict[str, str]:
    """Either ``email`` + ``code``, or the mailed ``token``."""
    if body.token:
        await password_reset.reset_with_link(body.token, body.new_password)
    else:
        assert body.email and body.code  # guaranteed by the request model
        await password_reset.reset(body.email, body.code, body.new_password)
    return {'message': 'Password changed. Sign in with the new one.'}


@app.post('/password/set/request', status_code=202)
async def request_password_code(
    authorization: Annotated[str | None, Header()] = None,
) -> dict[str, str]:
    """A signed-in account asks for a code to set or replace its password.

    An account created through SSO has no password, so there is no "current
    password" to ask for: owning the mailbox is the proof.
    """
    user = await security.authenticate(bearer_token(authorization))
    assert user.id is not None
    await password_reset.request_for_account(user.id)
    return {'message': 'A code was sent to your email.'}


@app.post('/password/set')
async def set_password(
    body: SetPasswordRequest,
    context: Context,
    authorization: Annotated[str | None, Header()] = None,
) -> dict[str, str]:
    user = await security.authenticate(bearer_token(authorization))
    assert user.id is not None
    await password_reset.set_password_with_code(
        user.id, body.code, body.new_password, context.user_agent, context.device_id
    )
    # This device stays signed in, but its access token was retired with the
    # password change: call POST /refresh to get a new one.
    return {'message': 'Password set. Other devices were signed out.'}


# -- SSO -------------------------------------------------------------------


@app.get('/oauth/{provider}/start')
async def oauth_start(
    provider: str,
    x_device_id: Annotated[str | None, Header()] = None,
    redirect_uri: str | None = None,
    code_challenge: str | None = None,
) -> RedirectResponse:
    """Send the browser to the provider; remember a nonce to check on return.

    A native app also sends its ``redirect_uri`` and PKCE ``code_challenge``.
    """
    state = new_state(x_device_id, *native_start(config, redirect_uri, code_challenge))
    redirect = RedirectResponse(auth.begin_oauth(provider, state))
    apply_cookie(redirect, oauth_state_cookie(config, state.nonce))
    return redirect


@app.get('/oauth/{provider}/callback')
async def oauth_callback(
    provider: str,
    request: Request,
    context: Context,
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
) -> RedirectResponse:
    decoded = decode_state(state or '')
    if decoded is None or not nonce_matches(decoded, request.cookies.get(STATE_COOKIE)):
        raise AuthBadRequestException('Invalid OAuth state')

    if decoded.is_native:
        return await native_oauth_callback(provider, decoded, code, error)

    assert config.frontend_url

    if error or not code:
        # The user pressed Cancel at the provider, or it refused: go back to
        # your frontend with a status it can show.
        cancelled = RedirectResponse(
            frontend_redirect(
                config.frontend_url, config.oauth_frontend_path, status='cancelled'
            )
        )
        apply_cookie(cancelled, clear_oauth_state_cookie())
        return cancelled

    try:
        tokens = await auth.oauth_callback(
            provider, code, sso_context(context, decoded)
        )
    except AuthException:
        raise
    except Exception as exc:
        raise sso_failure(exc) from exc

    # Back to your frontend. No token in the URL: the page then calls
    # POST /refresh, which reads the HttpOnly cookie set here.
    redirect = RedirectResponse(
        frontend_redirect(config.frontend_url, config.oauth_frontend_path, status='ok')
    )
    apply_cookie(
        redirect,
        refresh_cookie(config, tokens['refresh_token'], tokens['refresh_expire_in']),
    )
    apply_cookie(redirect, clear_oauth_state_cookie())
    return redirect


async def native_oauth_callback(
    provider: str, decoded: OAuthState, code: str | None, error: str | None
) -> RedirectResponse:
    """A native app's sign-in: send the system browser back to the app with a
    one-time code. No token is ever put in a URL."""
    target = native_target(config, decoded)
    if error or not code:
        result = native_return(target, error='cancelled')
    else:
        assert decoded.code_challenge
        try:
            exchange = await auth.oauth_native_callback(
                provider, code, decoded.code_challenge
            )
        except AuthException:
            raise
        except Exception as exc:
            raise sso_failure(exc) from exc
        result = native_return(target, code=exchange)
    redirect = RedirectResponse(result)
    apply_cookie(redirect, clear_oauth_state_cookie())
    return redirect


@app.post('/oauth/exchange')
async def oauth_exchange(
    body: NativeCodeExchangeRequest, context: Context
) -> dict[str, str | int]:
    """The native app trades its one-time code and PKCE verifier for tokens.

    Tokens come back in the body, like token mode. Rate-limit this route.
    """
    tokens = await auth.exchange_native_code(body.code, body.code_verifier, context)
    return token_body(tokens)


# -- DEV ONLY: delete this route in production --------------------------------


@app.get('/_dev/outbox')
async def dev_outbox() -> list[dict[str, str]]:
    """Emails the mock "sent", so you can read the code while testing."""
    return [
        {'to': to, 'subject': subject, 'html': html}
        for to, subject, html in outbox.sent
    ]
