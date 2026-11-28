"""The same flows as fastapi_app.py, as plain Django views plus their routes.

Add the views to your project and include ``urlpatterns`` from your urls.py.
``SyncAuthService`` wraps ``AuthService``; the verification and reset services
are async-only, so run them through ``sync_auth.bridge.run(...)``.
"""

import json
from collections.abc import Callable
from functools import wraps
from typing import Any

from django.http import HttpRequest, HttpResponse, JsonResponse
from django.shortcuts import redirect
from django.urls import path
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST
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

sync_auth = SyncAuthService(auth)
run = sync_auth.bridge.run


# -- framework glue --------------------------------------------------------


def apply_cookie(response: HttpResponse, spec: CookieSpec) -> None:
    if spec.value is None:
        response.delete_cookie(spec.key, samesite=spec.samesite)
        return
    response.set_cookie(
        spec.key,
        spec.value,
        max_age=spec.max_age,
        httponly=spec.httponly,
        secure=spec.secure,
        samesite=spec.samesite,
    )


def request_context(request: HttpRequest) -> RequestContext:
    return RequestContext(
        user_agent=request.headers.get('User-Agent', 'unknown'),
        client_ip=request.META.get('REMOTE_ADDR'),
        device_id=request.headers.get('X-Device-Id'),
    )


def auth_view(view: Callable[..., HttpResponse]) -> Callable[..., HttpResponse]:
    """Maps ``AuthException`` to its status code as JSON."""

    @wraps(view)
    def wrapper(request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        try:
            return view(request, *args, **kwargs)
        except AuthException as exc:
            return JsonResponse(
                {'message': exc.message, 'details': exc.details},
                status=exc.status_hint,
            )
        except (ValidationError, ValueError) as exc:
            # A body that is not valid JSON, not an object, or fails the model.
            problems = (
                exc.errors(
                    include_url=False, include_context=False, include_input=False
                )
                if isinstance(exc, ValidationError)
                else None
            )
            return JsonResponse(
                {'message': 'Invalid request', 'details': problems}, status=422
            )

    return wrapper


def post_view(view: Callable[..., HttpResponse]) -> Callable[..., HttpResponse]:
    # Token endpoints: the refresh cookie is not used to authorise them, so CSRF
    # protection does not apply. Keep it on any view that acts on a session cookie.
    return csrf_exempt(require_POST(auth_view(view)))


def body(request: HttpRequest) -> dict[str, Any]:
    data = json.loads(request.body or b'{}')
    if not isinstance(data, dict):
        raise ValueError('The request body must be a JSON object')
    return data


def started(request: HttpRequest, tokens: TokenData) -> HttpResponse:
    """Web: refresh token in an HttpOnly cookie. Token mode: in the JSON body."""
    if is_token_mode(request.headers.get('X-Auth-Mode')):
        return JsonResponse(token_body(tokens))
    response = JsonResponse(
        {'access_token': tokens['access_token'], 'expire_in': tokens['expire_in']}
    )
    apply_cookie(
        response,
        refresh_cookie(config, tokens['refresh_token'], tokens['refresh_expire_in']),
    )
    return response


def message(text: str, status: int = 200) -> JsonResponse:
    return JsonResponse({'message': text}, status=status)


# -- register and verify the email ----------------------------------------


@post_view
def register(request: HttpRequest) -> HttpResponse:
    data = UserRegisterRequest.model_validate(body(request))
    user = sync_auth.register(data.email, data.password)
    run(email_verification.send_code(user.email))
    return message('Check your inbox for the verification code.', 201)


@post_view
def verify_email(request: HttpRequest) -> HttpResponse:
    data = VerifyEmailRequest.model_validate(body(request))
    run(email_verification.verify(data.email, data.code))
    return message('Email verified. You can sign in.')


@post_view
def verify_email_link(request: HttpRequest) -> HttpResponse:
    data = VerifyEmailLinkRequest.model_validate(body(request))
    run(email_verification.verify_link(data.token))
    return message('Email verified. You can sign in.')


@post_view
def resend_verification(request: HttpRequest) -> HttpResponse:
    data = ResendVerificationRequest.model_validate(body(request))
    run(email_verification.resend(data.email))
    return message('If the account needs verifying, a new code was sent.', 202)


# -- sessions --------------------------------------------------------------


@post_view
def login(request: HttpRequest) -> HttpResponse:
    data = UserLoginRequest.model_validate(body(request))
    return started(request, sync_auth.login(data, request_context(request)))


def submitted_refresh_token(request: HttpRequest) -> str | None:
    return pick_refresh_token(
        auth_mode=request.headers.get('X-Auth-Mode'),
        ajax_header=request.headers.get('X-Requested-With'),
        cookie=request.COOKIES.get(REFRESH_COOKIE),
        body_token=body(request).get('refresh_token'),
    )


@post_view
def refresh(request: HttpRequest) -> HttpResponse:
    token = submitted_refresh_token(request)
    if not token:
        raise AuthBadRequestException('No refresh token')
    return started(request, sync_auth.refresh(token, request_context(request)))


@post_view
def logout(request: HttpRequest) -> HttpResponse:
    token = submitted_refresh_token(request)
    if token:
        sync_auth.logout(token)
    response = HttpResponse(status=204)
    apply_cookie(response, clear_refresh_cookie(config))
    return response


# -- forgot / reset password ----------------------------------------------


@post_view
def forgot_password(request: HttpRequest) -> HttpResponse:
    data = ForgotPasswordRequest.model_validate(body(request))
    run(password_reset.request(data.email))
    return message('If the account exists, a reset code was sent.', 202)


@post_view
def reset_password(request: HttpRequest) -> HttpResponse:
    data = ResetPasswordRequest.model_validate(body(request))
    if data.token:
        run(password_reset.reset_with_link(data.token, data.new_password))
    else:
        assert data.email and data.code  # guaranteed by the request model
        run(password_reset.reset(data.email, data.code, data.new_password))
    return message('Password changed. Sign in with the new one.')


def signed_in_user(request: HttpRequest):
    return run(
        security.authenticate(bearer_token(request.headers.get('Authorization')))
    )


@post_view
def request_password_code(request: HttpRequest) -> HttpResponse:
    """A signed-in account asks for a code to set or replace its password.

    An account created through SSO has no password, so there is no "current
    password" to ask for: owning the mailbox is the proof.
    """
    user = signed_in_user(request)
    run(password_reset.request_for_account(user.id))
    return message('A code was sent to your email.', 202)


@post_view
def set_password(request: HttpRequest) -> HttpResponse:
    data = SetPasswordRequest.model_validate(body(request))
    user = signed_in_user(request)
    context = request_context(request)
    run(
        password_reset.set_password_with_code(
            user.id, data.code, data.new_password, context.user_agent, context.device_id
        )
    )
    # This device stays signed in, but its access token was retired with the
    # password change: call POST /refresh to get a new one.
    return message('Password set. Other devices were signed out.')


# -- SSO -------------------------------------------------------------------


@require_GET
@auth_view
def oauth_start(request: HttpRequest, provider: str) -> HttpResponse:
    # A native app also sends redirect_uri and its PKCE code_challenge.
    state = new_state(
        request.headers.get('X-Device-Id'),
        *native_start(
            config, request.GET.get('redirect_uri'), request.GET.get('code_challenge')
        ),
    )
    response = redirect(auth.begin_oauth(provider, state))
    apply_cookie(response, oauth_state_cookie(config, state.nonce))
    return response


@require_GET
@auth_view
def oauth_callback(request: HttpRequest, provider: str) -> HttpResponse:
    decoded = decode_state(request.GET.get('state', ''))
    if decoded is None or not nonce_matches(decoded, request.COOKIES.get(STATE_COOKIE)):
        raise AuthBadRequestException('Invalid OAuth state')

    code = request.GET.get('code')
    if decoded.is_native:
        return native_oauth_callback(provider, decoded, code, request.GET.get('error'))

    assert config.frontend_url
    if request.GET.get('error') or not code:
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
            provider, code, sso_context(request_context(request), decoded)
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
) -> HttpResponse:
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
    # Not redirect(): Django refuses a redirect to a custom scheme such as
    # com.acme.app:/oauth. The target was checked against your allowlist above.
    response = HttpResponse(status=302)
    response['Location'] = result
    apply_cookie(response, clear_oauth_state_cookie())
    return response


@post_view
def oauth_exchange(request: HttpRequest) -> HttpResponse:
    """The native app trades its one-time code and PKCE verifier for tokens.

    Tokens come back in the body, like token mode. Rate-limit this view.
    """
    data = NativeCodeExchangeRequest.model_validate(body(request))
    tokens = sync_auth.exchange_native_code(
        data.code, data.code_verifier, request_context(request)
    )
    return JsonResponse(token_body(tokens))


# -- DEV ONLY: delete this view in production -----------------------------


@require_GET
def dev_outbox(request: HttpRequest) -> HttpResponse:
    """Emails the mock "sent", so you can read the code while testing."""
    return JsonResponse(
        [{'to': to, 'subject': s, 'html': html} for to, s, html in outbox.sent],
        safe=False,
    )


urlpatterns = [
    path('register', register),
    path('verify-email', verify_email),
    path('verify-email/link', verify_email_link),
    path('verify-email/resend', resend_verification),
    path('login', login),
    path('refresh', refresh),
    path('logout', logout),
    path('password/forgot', forgot_password),
    path('password/reset', reset_password),
    path('password/set/request', request_password_code),
    path('password/set', set_password),
    path('oauth/exchange', oauth_exchange),
    path('oauth/<str:provider>/start', oauth_start),
    path('oauth/<str:provider>/callback', oauth_callback),
    path('_dev/outbox', dev_outbox),
]
