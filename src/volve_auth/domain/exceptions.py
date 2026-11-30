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


class InvalidRefreshTokenException(InvalidTokenException):
    """Raised when a refresh token is malformed, unsigned, or missing claims."""

    code = 'invalid_refresh_token'

    def __init__(
        self, message: str = 'Invalid refresh token. Please log in again.'
    ) -> None:
        super().__init__(message=message)
        self.details = {'code': 'INVALID_REFRESH_TOKEN'}


class SessionNotFoundException(InvalidTokenException):
    """Raised when the refresh token's session record does not exist."""

    code = 'session_not_found'

    def __init__(
        self, message: str = 'Session not found. Please log in again.'
    ) -> None:
        super().__init__(message=message)
        self.details = {'code': 'SESSION_NOT_FOUND'}


class SessionExpiredException(InvalidTokenException):
    """Raised when a refresh session or its absolute lifetime has expired."""

    code = 'session_expired'

    def __init__(self, message: str = 'Session expired. Please log in again.') -> None:
        super().__init__(message=message)
        self.details = {'code': 'SESSION_EXPIRED'}


class SessionRevokedException(InvalidTokenException):
    """Raised when a refresh token or its session family has been revoked."""

    code = 'session_revoked'

    def __init__(self, message: str = 'Session revoked. Please log in again.') -> None:
        super().__init__(message=message)
        self.details = {'code': 'SESSION_REVOKED'}


class SessionFingerprintMismatchException(InvalidTokenException):
    """Raised when a refresh request's client fingerprint does not match."""

    code = 'session_fingerprint_mismatch'

    def __init__(
        self, message: str = 'Session client mismatch. Please log in again.'
    ) -> None:
        super().__init__(message=message)
        self.details = {'code': 'SESSION_FINGERPRINT_MISMATCH'}


class SessionUserInactiveException(InvalidTokenException):
    """Raised when the user behind a refresh session is missing or disabled."""

    code = 'session_user_inactive'

    def __init__(self, message: str = 'Account is disabled or unavailable.') -> None:
        super().__init__(message=message)
        self.details = {'code': 'SESSION_USER_INACTIVE'}


class AccessTokenExpiredException(AuthUnauthorizedException):
    """Raised when an access token's ``exp`` claim is in the past."""

    code = 'access_token_expired'

    def __init__(self, message: str = 'Access token expired') -> None:
        super().__init__(message=message, details={'code': 'ACCESS_TOKEN_EXPIRED'})


class InvalidAccessTokenException(AuthUnauthorizedException):
    """Raised when an access token is malformed, invalid, or missing required claims."""

    code = 'invalid_access_token'

    def __init__(self, message: str = 'Could not validate credentials') -> None:
        super().__init__(message=message, details={'code': 'INVALID_ACCESS_TOKEN'})


class SecurityStampMismatchException(AuthUnauthorizedException):
    """Raised when an access token's security stamp no longer matches the user."""

    code = 'security_stamp_mismatch'

    def __init__(self, message: str = 'Session expired or invalidated') -> None:
        super().__init__(message=message, details={'code': 'SECURITY_STAMP_MISMATCH'})


class AccessTokenSessionRevokedException(AuthUnauthorizedException):
    """Raised when a session-bound access token references an inactive session."""

    code = 'session_revoked'

    def __init__(self, message: str = 'Session has been revoked') -> None:
        super().__init__(message=message, details={'code': 'SESSION_REVOKED'})


class IdentityNotFoundException(AuthUnauthorizedException):
    """Raised when the subject of an access token does not exist."""

    code = 'identity_not_found'

    def __init__(self, message: str = 'Identity not found') -> None:
        super().__init__(message=message, details={'code': 'IDENTITY_NOT_FOUND'})


class IdentityDisabledException(AuthUnauthorizedException):
    """Raised when the subject of an access token is disabled."""

    code = 'account_disabled'

    def __init__(self, message: str = 'Account is disabled') -> None:
        super().__init__(message=message, details={'code': 'ACCOUNT_DISABLED'})
