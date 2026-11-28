BAD_REQUEST = 400
UNAUTHORIZED = 401
FORBIDDEN = 403
CONFLICT = 409
TOO_MANY_REQUESTS = 429


class AuthException(Exception):
    """Base for authentication errors; free of any web framework.

    ``status_hint`` is the HTTP status a web adapter should answer with, and
    ``code`` a stable machine-readable name for the failure.
    """

    code = 'auth_error'

    def __init__(
        self,
        message: str = 'Authentication error',
        status_hint: int = UNAUTHORIZED,
        details: dict[str, object] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_hint = status_hint
        self.details = details


class AuthBadRequestException(AuthException):
    code = 'bad_request'

    def __init__(self, message: str, details: dict[str, object] | None = None) -> None:
        super().__init__(message=message, status_hint=BAD_REQUEST, details=details)


class AuthUnauthorizedException(AuthException):
    code = 'unauthorized'

    def __init__(self, message: str, details: dict[str, object] | None = None) -> None:
        super().__init__(message=message, status_hint=UNAUTHORIZED, details=details)


class AuthForbiddenException(AuthException):
    code = 'forbidden'

    def __init__(self, message: str, details: dict[str, object] | None = None) -> None:
        super().__init__(message=message, status_hint=FORBIDDEN, details=details)


class InvalidTokenException(AuthException):
    """Raised when a verification or session token is invalid or expired."""

    def __init__(self, message: str = 'Invalid or expired token') -> None:
        super().__init__(message=message, status_hint=UNAUTHORIZED)


class UserAlreadyExistsException(AuthException):
    """Raised when trying to register an email that is already in use."""

    def __init__(self, message: str = 'Email already registered') -> None:
        super().__init__(message=message, status_hint=CONFLICT)


class InvalidCredentialsException(AuthException):
    """Raised when login fails due to wrong email/password."""

    def __init__(self, message: str = 'Invalid email or password') -> None:
        super().__init__(message=message, status_hint=UNAUTHORIZED)


class InvalidOtpException(AuthException):
    """Raised when a consumer code is unknown, expired, spent or exhausted.

    One exception for every refusal on purpose: a caller must not be able to
    tell "no code was issued" from "the code expired" from "too many wrong
    guesses", because each distinction is a free oracle for guessing the
    remaining ones.
    """

    def __init__(self, message: str = 'Invalid or expired OTP') -> None:
        super().__init__(message=message, status_hint=UNAUTHORIZED)


class OtpTooFrequentException(AuthException):
    """Raised when a phone asks for a new code before the cooldown elapses."""

    def __init__(
        self,
        message: str = 'An OTP was recently sent to this phone number',
        retry_after: int | None = None,
    ) -> None:
        super().__init__(message=message, status_hint=TOO_MANY_REQUESTS)
        if retry_after is not None:
            self.details = {'retry_after': retry_after}


class EmailNotVerifiedException(AuthException):
    """Raised when valid credentials belong to an account with an unverified email.

    `details` carries `email_verified: false` so the client can open the
    verification step instead of showing a generic login failure.
    """

    def __init__(self, email: str) -> None:
        super().__init__(message='Email not verified', status_hint=FORBIDDEN)
        self.details = {'email_verified': False, 'email': email}


class AccountDisabledException(AuthForbiddenException):
    """The credentials are right but the account has been deactivated."""

    code = 'account_disabled'

    def __init__(self) -> None:
        super().__init__('Account is disabled', details={'code': 'ACCOUNT_DISABLED'})


class PasswordNotSetException(AuthException):
    """The account has no password, for example because it only signs in with SSO."""

    code = 'password_not_set'

    def __init__(self) -> None:
        super().__init__(
            'This account has no password. Sign in with your provider, or use '
            '"forgot password" to set one.',
            status_hint=BAD_REQUEST,
            details={'code': 'PASSWORD_NOT_SET'},
        )
