import hmac
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import NoReturn, cast
from uuid import UUID as PyUUID
from uuid import uuid4

from volve_auth.application.email_verification_service import normalize_email
from volve_auth.application.jwt_manager import JWTManager
from volve_auth.application.native_oauth import (
    EXCHANGE_CODE_TTL,
    hash_exchange_code,
    is_valid_challenge,
    new_exchange_code,
    verifier_matches,
)
from volve_auth.application.oauth_flow import OAuthState, encode_state
from volve_auth.application.oauth_identity import OAuthIdentity
from volve_auth.application.ports import (
    AuthUnitOfWork,
    IAuthRepository,
    IEmailProvider,
    IOauthProviderRegistry,
    IOnboardingStatus,
    TokenData,
)
from volve_auth.application.request_context import RequestContext
from volve_auth.domain.exceptions import (
    AccountDisabledException,
    AuthBadRequestException,
    AuthForbiddenException,
    AuthUnauthorizedException,
    EmailNotVerifiedException,
    InvalidCredentialsException,
    InvalidTokenException,
    PasswordNotSetException,
    UserAlreadyExistsException,
)
from volve_auth.domain.models import (
    DeviceSession,
    ExchangeCode,
    ProviderName,
    User,
)
from volve_auth.internal.password_hasher import PasswordService

from .dtos import UserLoginRequest


@dataclass
class AuthService:
    """Auth use cases, each reaching its repository through the unit of work.

    The unit of work owns the transaction and hands out the repository bound
    to it, so a credential read and the session row written from it share one
    session. Every method that touches the database opens the scope itself,
    which is what lets a caller compose them — ``refresh`` calls the session
    revocation that ``revoke_all_sessions`` also exposes, and neither has to
    be inside the other's scope.
    """

    uow: AuthUnitOfWork
    password_service: PasswordService
    jwt_manager: JWTManager
    email_provider: IEmailProvider
    oauth_registry: IOauthProviderRegistry
    onboarding: IOnboardingStatus | None = None
    #: Answer a password login for an account that has no password (it only
    #: signs in with SSO) with ``PasswordNotSetException`` so the client can
    #: point the person at their provider or at "forgot password". That tells a
    #: caller the address exists and is SSO-only; set this to False to answer
    #: with the same generic error as a wrong password instead.
    reveal_passwordless_accounts: bool = True

    async def register(
        self, email: str, plain_password: str, full_name: str | None = None
    ) -> User:
        normalized_email = normalize_email(email)
        async with self.uow:
            repository = self.uow.auth
            if await repository.exists_by_email(normalized_email):
                raise UserAlreadyExistsException()

            hashed_password = self.password_service.hash_password(plain_password)
            new_user = User(
                email=normalized_email,
                password=hashed_password,
                full_name=full_name,
                is_active=True,
                is_email_verified=False,
            )
            saved_user = await repository.save(new_user)

        return saved_user

    async def login(
        self,
        user_login: UserLoginRequest,
        context: RequestContext,
    ) -> TokenData:
        normalized_email = normalize_email(user_login.email)
        async with self.uow:
            repository = self.uow.auth
            user = await repository.find_by_email(normalized_email)
            if not user:
                self.password_service.equalize_timing(user_login.password)
                raise InvalidCredentialsException()

            if not user.password:
                if self.reveal_passwordless_accounts:
                    raise PasswordNotSetException()
                self.password_service.equalize_timing(user_login.password)
                raise InvalidCredentialsException()

            is_valid = self.password_service.verify_password(
                user.password, user_login.password
            )
            if not is_valid:
                raise InvalidCredentialsException()

            if not user.id:
                raise InvalidCredentialsException()

            # Only reached with a correct password, so these answers cannot be
            # used to learn which addresses are registered.
            if not user.is_active:
                raise AccountDisabledException()

            if not user.is_email_verified:
                raise EmailNotVerifiedException(user.email)

            if self.password_service.needs_rehash(user.password):
                # The password was just proven, so upgrade a hash made with
                # older argon2 parameters while the plaintext is at hand.
                # Not a password change, so the change timestamp is carried over.
                await repository.update_password(
                    user.id,
                    self.password_service.hash_password(user_login.password),
                    changed_at=user.password_changed_at,
                )

            tokens = await self._issue_tokens(repository, user, context)

        return await self._with_onboarding(tokens, user)

    async def _issue_tokens(
        self,
        repository: IAuthRepository,
        user: User,
        context: RequestContext,
    ) -> TokenData:
        access_token, access_expire_delta = self.create_access_token(
            user, context.fingerprint
        )
        refresh_token, refresh_expire_delta = await self.create_refresh_token(
            repository, user, context
        )
        return self.create_response_tokens(
            access_token, access_expire_delta, refresh_token, refresh_expire_delta
        )

    async def refresh(
        self,
        refresh_token: str,
        context: RequestContext,
    ) -> TokenData:
        try:
            payload = self.jwt_manager.decode_token(refresh_token, is_refresh=True)
            user_id_str = payload.get('sub')
            jti_str = payload.get('jti')
            if not user_id_str or not jti_str:
                self._raise_invalid_session()
            user_id = PyUUID(user_id_str)
            jti = PyUUID(jti_str)
        except Exception as e:
            self._raise_invalid_session(e)

        async with self.uow:
            repository = self.uow.auth
            db_token = await repository.find_refresh_token_by_jti(jti)
            if not db_token:
                self._raise_invalid_session()

            if db_token.revoked_at:
                # A rotated token is being replayed, so the family is treated
                # as stolen and every session of the account ends. Inlined
                # rather than calling `revoke_all_sessions`, which opens its
                # own scope: nesting one unit of work inside another would
                # release the session the outer scope is still using. The
                # refusal is raised after the scope commits; raised from
                # inside it, the scope would roll the revocation back.
                await self._revoke_all_sessions(repository, user_id)
            elif db_token.expires_at < datetime.now(UTC):
                self._raise_invalid_session()
            elif hmac.compare_digest(str(payload.get('ftp', '')), context.fingerprint):
                user = await repository.find_by_id(user_id)
                if not user or not user.is_active:
                    self._raise_invalid_session()

                if await repository.revoke_refresh_token_by_jti(jti):
                    access_token, access_expire_delta = self.create_access_token(
                        user, context.fingerprint
                    )
                    (
                        refresh_token,
                        refresh_expire_delta,
                    ) = await self.create_refresh_token(repository, user, context)
                    return self.create_response_tokens(
                        access_token,
                        access_expire_delta,
                        refresh_token,
                        refresh_expire_delta,
                    )

                # Another request revoked this token between the read above and
                # now, so it was used twice: treat it as a replay, like a token
                # that was already revoked when it arrived.
                await self._revoke_all_sessions(repository, user_id)
            else:
                # The token is being presented by a client other than the one
                # it was issued to. Its session is ended here and the refusal
                # is raised once the scope has committed, so the revocation
                # sticks.
                await repository.revoke_refresh_token_by_jti(jti)

        self._raise_invalid_session()

    async def revoke_all_sessions(self, user_id: PyUUID) -> None:
        """Invalidates all tokens for a user by changing their security stamp."""
        async with self.uow:
            await self._revoke_all_sessions(self.uow.auth, user_id)

    async def change_password(
        self,
        user_id: PyUUID,
        current_password: str,
        new_password: str,
        user_agent: str | None,
        device_id: str | None = None,
    ) -> None:
        """Replace a signed-in account's password and end its other sessions.

        Both halves of the teardown happen: the security stamp is rotated,
        which invalidates every outstanding access token on every device at
        once, and every session row but the caller's is revoked. An access
        token is never checked against a session row, so the rows alone would
        leave a token already in a thief's hands working until it expired.

        The caller's own access token dies with the rotation, deliberately.
        The caller recovers without signing in again: their refresh row
        survives, and refresh never reads the stamp, so the next refresh mints
        a fresh pair carrying the new one.

        The caller's session is found from the client it calls with, so a
        request that carries none cannot say which session to keep. It is
        refused rather than guessed at: keeping no session would sign the
        person who asked out, and keeping an arbitrary one would let someone
        else hold on to the account. A wrong current password and an
        unresolvable client are both settled before anything is written, so a
        refused change leaves the old password and the old stamp in place, and
        a failure in either write rolls both back together.
        """
        async with self.uow:
            repository = self.uow.auth
            user = await repository.find_by_id(user_id)
            if not user:
                raise AuthUnauthorizedException('User identity is not initialized')

            if not user.password:
                # Nothing to compare the current password with: the person has
                # to prove they own the mailbox instead, with a code.
                raise PasswordNotSetException()

            if not self.password_service.verify_password(
                user.password, current_password
            ):
                raise InvalidCredentialsException()

            keep_session_id = await repository.find_session_by_client(
                user_id, user_agent, device_id
            )
            if keep_session_id is None:
                raise AuthBadRequestException(
                    'This request does not identify a known session of the '
                    'account, so the password was not changed. Send the same '
                    'User-Agent and X-Device-Id headers used to sign in.'
                )

            await repository.update_password(
                user_id,
                self.password_service.hash_password(new_password),
                changed_at=datetime.now(UTC),
            )
            await repository.rotate_security_stamp(user_id)
            await repository.revoke_other_user_tokens(user_id, keep_session_id)

    async def _revoke_all_sessions(
        self, repository: IAuthRepository, user_id: PyUUID
    ) -> None:
        """The revocation itself, for a caller that already opened the scope."""
        await repository.rotate_security_stamp(user_id)
        await repository.revoke_all_user_tokens(user_id)

    async def start_session(
        self,
        user: User,
        context: RequestContext,
    ) -> TokenData:
        """Open a session for a user whose identity was just proven another way."""
        async with self.uow:
            access_token, access_expire_delta = self.create_access_token(
                user, context.fingerprint
            )
            refresh_token, refresh_expire_delta = await self.create_refresh_token(
                self.uow.auth, user, context
            )
            tokens = self.create_response_tokens(
                access_token, access_expire_delta, refresh_token, refresh_expire_delta
            )

        return await self._with_onboarding(tokens, user)

    async def _with_onboarding(self, tokens: TokenData, user: User) -> TokenData:
        """Tell the client whether to send this account to onboarding.

        Asked after the session is committed and outside its unit of work, so
        the answer comes from the organizations module's own scope.
        """
        if self.onboarding is not None and user.id is not None:
            tokens['onboarding_required'] = await self.onboarding.is_required(user.id)
        return tokens

    def begin_oauth(self, provider: ProviderName, state: OAuthState) -> str:
        return self.oauth_registry.get(provider).begin(encode_state(state))

    async def oauth_callback(
        self,
        provider: ProviderName,
        code: str,
        context: RequestContext,
    ) -> TokenData:
        """Generic OAuth callback.

        Looks up the right provider via the registry, exchanges the code, links
        the (provider, provider_account_id) tuple to the user and issues a
        per-device session.
        """
        identity = await self._fetch_identity(provider, code)

        async with self.uow:
            user = await self._user_for_identity(self.uow.auth, provider, identity)
            tokens = await self._issue_tokens(self.uow.auth, user, context)

        return tokens

    async def oauth_native_callback(
        self, provider: ProviderName, code: str, code_challenge: str
    ) -> str:
        """Finish a native app's SSO and hand back a one-time exchange code.

        No session is opened here: the provider redirect reaches the system
        browser, not the app. The returned code, with the verifier behind
        ``code_challenge``, is redeemed through :meth:`exchange_native_code`.
        """
        if not is_valid_challenge(code_challenge):
            raise AuthBadRequestException('Invalid code_challenge')
        identity = await self._fetch_identity(provider, code)

        exchange_code = new_exchange_code()
        async with self.uow:
            user = await self._user_for_identity(self.uow.auth, provider, identity)
            await self.uow.exchange_code.issue(
                ExchangeCode(
                    code_hash=hash_exchange_code(exchange_code),
                    user_id=cast(PyUUID, user.id),
                    code_challenge=code_challenge,
                    expires_at=datetime.now(UTC) + EXCHANGE_CODE_TTL,
                )
            )
        return exchange_code

    async def exchange_native_code(
        self, code: str, code_verifier: str, context: RequestContext
    ) -> TokenData:
        """Trade an exchange code and its PKCE verifier for a session.

        A code is spent by the first attempt, right or wrong, so a wrong
        verifier cannot be retried. The refusal is raised after the scope so
        that the spent code stays spent.
        """
        tokens: TokenData | None = None
        async with self.uow:
            row = await self.uow.exchange_code.consume(hash_exchange_code(code))
            if (
                row is not None
                and row.expires_at > datetime.now(UTC)
                and verifier_matches(code_verifier, row.code_challenge)
            ):
                user = await self.uow.auth.find_by_id(row.user_id)
                if user is not None and user.id and user.is_active:
                    tokens = await self._issue_tokens(self.uow.auth, user, context)
        if tokens is None:
            raise InvalidTokenException('Invalid or expired code')
        return tokens

    async def _fetch_identity(self, provider: ProviderName, code: str) -> OAuthIdentity:
        identity = await self.oauth_registry.get(provider).complete(code)
        if not identity.account_id or not identity.email:
            raise InvalidTokenException(f'Invalid data from {provider}')
        return identity

    async def _user_for_identity(
        self,
        repository: IAuthRepository,
        provider: ProviderName,
        identity: OAuthIdentity,
    ) -> User:
        """The local account behind a provider identity, linked or created."""
        provider_account_id = identity.account_id
        email = normalize_email(identity.email)
        account = await repository.find_account_by_provider(
            provider, provider_account_id
        )
        if account:
            user = await repository.find_by_id(account.user_id)
            if not user or not user.id:
                self._raise_invalid_session()
        else:
            if not identity.email_verified:
                # First sign-in with this provider account: it is matched
                # or created by email, so the provider must have confirmed
                # that address. Otherwise whoever can set it there could
                # claim the local account that owns it, or squat one for
                # its real owner. A provider account that is already
                # linked is not asked again.
                raise AuthForbiddenException(
                    f'{provider} has not verified this email address',
                    details={'code': 'OAUTH_EMAIL_NOT_VERIFIED'},
                )
            user = await repository.find_by_email(email)
            if user and user.id:
                if not user.is_email_verified:
                    # Whoever registered this address by password never
                    # proved they own it, and the real owner is signing
                    # in now. Their password must not outlive this link,
                    # nor any session issued from it.
                    user.password = ''
                    user.security_stamp = uuid4().hex
                user.is_email_verified = True
                user = await repository.save(user)
                await repository.link_oauth_account(
                    user_id=cast(PyUUID, user.id),
                    provider=provider,
                    provider_account_id=provider_account_id,
                    access_token=identity.access_token,
                    refresh_token=identity.refresh_token,
                    expires_at=(
                        datetime.fromtimestamp(identity.expires_in, tz=UTC)
                        if identity.expires_in
                        else None
                    ),
                    token_type=identity.token_type,
                    scope=identity.scope,
                    id_token=identity.id_token,
                )
            else:
                new_user = User(
                    email=email,
                    password='',
                    full_name=identity.name,
                    is_email_verified=True,
                )
                user = await repository.save(new_user)
                if user and user.id:
                    await repository.link_oauth_account(
                        user_id=user.id,
                        provider=provider,
                        provider_account_id=provider_account_id,
                    )

        if not user or not user.id:
            self._raise_invalid_session()

        if not user.is_active:
            raise AccountDisabledException()
        return user

    async def logout(self, refresh_token: str) -> None:
        try:
            payload = self.jwt_manager.decode_token(refresh_token, is_refresh=True)
            jti = payload['jti']
            async with self.uow:
                await self.uow.auth.revoke_refresh_token_by_jti(PyUUID(jti))
        except Exception:
            pass

    async def list_active_sessions(self, user_id: PyUUID) -> list[DeviceSession]:
        async with self.uow:
            return await self.uow.auth.list_active_sessions(user_id)

    async def revoke_device_session(self, user_id: PyUUID, session_id: PyUUID) -> bool:
        async with self.uow:
            return await self.uow.auth.revoke_device_session(user_id, session_id)

    def create_access_token(
        self, user: User, fingerprint: str
    ) -> tuple[str, timedelta]:
        access_expire_delta, access_expire_at, access_issue_at = (
            self.jwt_manager.get_expired_times()
        )
        access_payload = self.jwt_manager.get_access_payload(
            user, fingerprint, access_expire_at, access_issue_at
        )
        access_token = self.jwt_manager.create_access_token(
            access_payload,
            access_expire_at,
        )
        return access_token, access_expire_delta

    async def create_refresh_token(
        self,
        repository: IAuthRepository,
        user: User,
        context: RequestContext,
    ) -> tuple[str, timedelta]:
        """Issues a refresh token and records its session row.

        Takes the repository rather than reaching for one, because it always
        runs inside a scope the caller already opened: the session row has to
        land in the same transaction as the token it belongs to.
        """
        refresh_expire_delta, refresh_expire_at, refresh_issue_at = (
            self.jwt_manager.get_expired_times(is_refresh=True)
        )
        user_id = cast(PyUUID, user.id)
        jti = await repository.create_refresh_token_session(
            user_id,
            refresh_expire_at,
            user_agent=context.user_agent,
            forwarded_ip=context.ip,
            device_id=context.device_id,
        )

        refresh_payload = self.jwt_manager.get_refresh_payload(
            user, context.fingerprint, str(jti), refresh_expire_at, refresh_issue_at
        )
        refresh_token = self.jwt_manager.create_refresh_token(refresh_payload)
        return refresh_token, refresh_expire_delta

    def create_response_tokens(
        self,
        access_token: str,
        access_expire_delta: timedelta,
        refresh_token: str,
        refresh_expire_delta: timedelta,
    ) -> TokenData:
        return {
            'access_token': access_token,
            'refresh_token': refresh_token,
            'token_type': 'bearer',
            'expire_in': int(access_expire_delta.total_seconds()),
            'refresh_expire_in': int(refresh_expire_delta.total_seconds()),
        }

    def _raise_invalid_session(
        self, original_error: Exception | None = None
    ) -> NoReturn:
        message = 'Invalid or expired session. Please log in again.'
        if original_error:
            raise InvalidTokenException(message) from original_error
        raise InvalidTokenException(message)
