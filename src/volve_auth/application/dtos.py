from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field, model_validator


class UserRegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=50)


class UserLoginRequest(BaseModel):
    email: str
    password: str = Field(..., min_length=8, max_length=50)


class UserResponse(BaseModel):
    email: EmailStr
    full_name: str | None = None
    is_active: bool
    is_admin: bool
    is_email_verified: bool

    model_config = ConfigDict(from_attributes=True)


class RegisterResponse(UserResponse):
    cooldown_seconds: int


class ResendVerificationRequest(BaseModel):
    email: EmailStr


class VerifyEmailRequest(BaseModel):
    email: EmailStr
    code: str = Field(..., pattern=r'^\d{6}$')


class VerifyEmailLinkRequest(BaseModel):
    token: str = Field(..., min_length=20, max_length=128)


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ForgotPasswordResponse(BaseModel):
    cooldown_seconds: int


class SetPasswordRequest(BaseModel):
    """A signed-in account sets or replaces its password with the emailed code."""

    code: str = Field(..., pattern=r'^\d{6}$')
    new_password: str = Field(..., min_length=8, max_length=50)


class NativeCodeExchangeRequest(BaseModel):
    """A native app trades the one-time ``code`` and its PKCE verifier for tokens."""

    code: str = Field(..., min_length=1, max_length=256)
    code_verifier: str = Field(..., min_length=43, max_length=128)


class ResetPasswordRequest(BaseModel):
    """Either the typed ``code`` with its ``email``, or the mailed ``token``."""

    new_password: str = Field(..., min_length=8, max_length=50)
    email: EmailStr | None = None
    code: str | None = Field(default=None, pattern=r'^\d{6}$')
    token: str | None = Field(default=None, min_length=20, max_length=128)

    @model_validator(mode='after')
    def _one_proof(self) -> 'ResetPasswordRequest':
        has_code = self.email is not None and self.code is not None
        if has_code == (self.token is not None):
            raise ValueError('send either email and code, or token')
        return self


class ResendVerificationResponse(BaseModel):
    cooldown_seconds: int


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str | None = None
    token_type: str = 'bearer'
    expire_in: int
    refresh_expire_in: int
    #: Present on login and email verification; absent where the session is
    #: renewed or opened by a provider.
    onboarding_required: bool | None = None


class TokenRefreshRequest(BaseModel):
    refresh_token: str | None = None


class DeviceSessionResponse(BaseModel):
    id: UUID
    user_agent: str | None = None
    forwarded_ip: str | None = None
    device_id: str | None = None
    created_at: datetime
    expires_at: datetime

    model_config = ConfigDict(from_attributes=True)


class ChangePasswordRequest(BaseModel):
    """The same bounds the signup and reset forms apply."""

    current_password: str = Field(..., min_length=1, max_length=50)
    new_password: str = Field(..., min_length=8, max_length=50)


class SecurityOverviewResponse(BaseModel):
    active_sessions: int
    #: Null for an account that has never changed its password.
    last_password_change: datetime | None = None
    sessions: list[DeviceSessionResponse] = Field(default_factory=list)


class SignOutEverywhereRequest(BaseModel):
    sign_out_everywhere: bool = False


# --- Consumer OTP Models ---


class OTPRequest(BaseModel):
    phone: str = Field(..., description='Phone number with country code')


class OTPVerify(BaseModel):
    phone: str
    code: str
