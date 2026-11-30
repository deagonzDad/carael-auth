import hmac
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal, NoReturn, cast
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
    InvalidRefreshTokenException,
    InvalidTokenException,
    PasswordNotSetException,
    SessionExpiredException,
    SessionFingerprintMismatchException,
    SessionNotFoundException,
    SessionRevokedException,
    SessionUserInactiveException,
    UserAlreadyExistsException,
)
from volve_auth.domain.models import (
    DeviceSession,
    ExchangeCode,
    PasswordPolicy,
    ProviderName,
    User,
)
from volve_auth.internal.password_hasher import PasswordService

from .dtos import UserLoginRequest


def _utc_now() -> datetime:
    return datetime.now(UTC)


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
    #: Scope of revocation when a rotated refresh token is replayed.
    reuse_revocation: Literal['all_sessions', 'session_family'] = 'all_sessions'
    #: Keep a stable session identifier (``family_id``) across token rotations.
    stable_session_id: bool = False
    #: Bind issued access tokens to their refresh session via the ``sid`` claim.
    session_bound_access_tokens: bool = False
    #: Raise specific ``InvalidTokenException`` subclasses on refresh failures.
    detailed_session_errors: bool = False
    #: Revoke all user sessions if refresh is attempted for an inactive user.
    revoke_on_blocked_user: bool = False
    #: How refresh handles a client fingerprint mismatch.
    fingerprint_policy: Literal['revoke', 'refuse', 'ignore'] = 'revoke'
    #: Refuse ``start_session`` when ``user.is_active`` is False.
    start_session_requires_active: bool = False
    #: Optional password complexity policy enforced on register & change_password.
    password_policy: PasswordPolicy | None = None
    #: Keep the caller's own access token valid across ``change_password``.
    preserve_caller_session_on_password_change: bool = False
    #: Optional custom lookup for ``login`` (e.g. username or phone instead of email).
    identifier_lookup: (
        Callable[[IAuthRepository, str], Awaitable[User | None]] | None
    ) = None
    #: Require ``user.is_email_verified`` during password login.
    require_verified_email: bool = True
    #: Auto-provision a new local user on first OAuth sign-in when email is unknown.
    provision_unknown_identities: bool = True
    #: Clear an unverified password and rotate stamp when OAuth links by email.
    clear_unverified_password_on_link: bool = True
    #: Require authoritative OAuth email (verified + hosted domain or Gmail) on link.
    require_authoritative_oauth_email: bool = False
    #: Clock used for session/token expiry checks and password timestamps.
    clock: Callable[[], datetime] = _utc_now

    def __post_init__(self) -> None:
        if (
            self.preserve_caller_session_on_password_change
            and not self.session_bound_access_tokens
        ):
            raise ValueError(
                'preserve_caller_session_on_password_change=True requires '
                'session_bound_access_tokens=True'
            )

    async def register(
        self, email: str, plain_password: str, full_name: str | None = None
    ) -> User:
        if self.password_policy is not None:
            self.password_policy.validate(plain_password)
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
        async with self.uow:
            repository = self.uow.auth
            if self.identifier_lookup is not None:
                user = await self.identifier_lookup(repository, user_login.email)
            else:
                normalized_email = normalize_email(user_login.email)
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

            if self.require_verified_email and not user.is_email_verified:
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
        *,
        family_id: PyUUID | None = None,
        session_started_at: datetime | None = None,
        max_expire_at: datetime | None = None,
    ) -> TokenData:
        (
            refresh_token,
            refresh_expire_delta,
            jti,
            resolved_family_id,
        ) = await self._create_refresh_token_with_session(
            repository,
            user,
            context,
            family_id=family_id,
            session_started_at=session_started_at,
        )
        sid: str | None = None
        if self.session_bound_access_tokens:
            sid = str(resolved_family_id) if self.stable_session_id else str(jti)
        access_token, access_expire_delta = self.create_access_token(
            user,
            context.fingerprint,
            sid=sid,
            max_expire_at=max_expire_at,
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
                self._session_error(InvalidRefreshTokenException)
            user_id = PyUUID(user_id_str)
            jti = PyUUID(jti_str)
        except InvalidTokenException:
            raise
        except Exception as e:
            self._session_error(InvalidRefreshTokenException, e)

        error_cls: type[InvalidTokenException] = InvalidTokenException
        async with self.uow:
            repository = self.uow.auth
            db_token = await repository.find_refresh_token_by_jti(jti)
            if not db_token:
                error_cls = SessionNotFoundException
            elif db_token.revoked_at:
                # A rotated token is being replayed, so the family (or every
                # session of the account) ends. Inlined rather than calling
                # `revoke_all_sessions`, which opens its own scope. The refusal
                # is raised after the scope commits so the revocation sticks.
                if self.reuse_revocation == 'session_family':
                    await repository.revoke_session_family(
                        user_id, db_token.family_id or db_token.id
                    )
                else:
                    await self._revoke_all_sessions(repository, user_id)
                error_cls = SessionRevokedException
            else:
                now = self.clock()
                abs_minutes = self.jwt_manager.config.absolute_session_minutes
                origin = db_token.session_started_at or db_token.created_at
                absolute_deadline = (
                    origin + timedelta(minutes=abs_minutes)
                    if abs_minutes is not None
                    else None
                )
                if db_token.expires_at < now or (
                    absolute_deadline is not None and now >= absolute_deadline
                ):
                    error_cls = SessionExpiredException
                elif (
                    self.fingerprint_policy == 'ignore'
                    or hmac.compare_digest(
                        str(payload.get('ftp', '')), context.fingerprint
                    )
                ):
                    user = await repository.find_by_id(user_id)
                    if not user or not user.is_active:
                        if (
                            user is not None
                            and not user.is_active
                            and self.revoke_on_blocked_user
                        ):
                            await self._revoke_all_sessions(repository, user_id)
                        error_cls = SessionUserInactiveException
                    elif await repository.revoke_refresh_token_by_jti(jti):
                        return await self._issue_tokens(
                            repository,
                            user,
                            context,
                            family_id=db_token.family_id or db_token.id,
                            session_started_at=origin,
                            max_expire_at=absolute_deadline,
                        )
                    else:
                        # Another request revoked this token between the read
                        # above and now: treat it as a replay.
                        if self.reuse_revocation == 'session_family':
                            await repository.revoke_session_family(
                                user_id, db_token.family_id or db_token.id
                            )
                        else:
                            await self._revoke_all_sessions(repository, user_id)
                        error_cls = SessionRevokedException
                else:
                    # The token is being presented by a client other than the
                    # one it was issued to.
                    if self.fingerprint_policy == 'revoke':
                        await repository.revoke_refresh_token_by_jti(jti)
                    error_cls = SessionFingerprintMismatchException

        self._session_error(error_cls)

    async def revoke_all_sessions(self, user_id: PyUUID) -> None:
        """Invalidates all tokens for a user by changing their security stamp."""
        async with self.uow:
            await self._revoke_all_sessions(self.uow.auth, user_id)

    async def change_password(
        self,
        user_id: PyUUID,
        current_password: str,
        new_password: str,
        user_agent: str | None = None,
        device_id: str | None = None,
        *,
        keep_session_id: PyUUID | None = None,
    ) -> None:
        """Replace a signed-in account's password and end its other sessions.

        Both halves of the teardown happen: the security stamp is rotated,
        which invalidates every outstanding access token on every device at
        once (unless ``preserve_caller_session_on_password_change`` is True),
        and every session row but the caller's is revoked.

        The caller's session is taken from ``keep_session_id`` when provided, or
        otherwise resolved from the client headers it calls with. A wrong
        current password, policy violation, and an unresolvable client are all
        settled before anything is written.
        """
        if self.password_policy is not None:
            self.password_policy.validate(new_password)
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

            if (
                self.password_policy is not None
                and self.password_policy.forbid_reuse
                and (
                    new_password == current_password
                    or self.password_service.verify_password(
                        user.password, new_password
                    )
                )
            ):
                raise AuthBadRequestException(
                    'New password must be different from the current password',
                    details={'code': 'PASSWORD_REUSED'},
                )

            resolved_keep_id = (
                keep_session_id
                if keep_session_id is not None
                else await repository.find_session_by_client(
                    user_id, user_agent, device_id
                )
            )
            if resolved_keep_id is None:
                raise AuthBadRequestException(
                    'This request does not identify a known session of the '
                    'account, so the password was not changed. Send the same '
                    'User-Agent and X-Device-Id headers used to sign in.'
                )

            await repository.update_password(
                user_id,
                self.password_service.hash_password(new_password),
                changed_at=self.clock(),
            )
            if not self.preserve_caller_session_on_password_change:
                await repository.rotate_security_stamp(user_id)
            await repository.revoke_other_user_tokens(user_id, resolved_keep_id)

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
        if self.start_session_requires_active and not user.is_active:
            raise AccountDisabledException()
        async with self.uow:
            tokens = await self._issue_tokens(self.uow.auth, user, context)

        return await self._with_onboarding(tokens, user)

    async def _with_onboarding(self, tokens: TokenData, user: User) -> TokenData:
        """Tell the client whether to send this account to onboarding.

        Asked after the session is committed and outside its unit of work, so
        the answer comes from the organizations module's own scope.
        """
        if self.onboarding is not None and user.id is not None:
            tokens['onboarding_required'] = await self.onboarding.is_required(user.id)
        if user.must_change_password:
            tokens['must_change_password'] = True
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
                    expires_at=self.clock() + EXCHANGE_CODE_TTL,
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
                and row.expires_at > self.clock()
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
            if (
                self.require_authoritative_oauth_email
                and not identity.email_authoritative
            ):
                raise AuthForbiddenException(
                    f'{provider} is not authoritative for this email domain',
                    details={'code': 'OAUTH_EMAIL_NOT_AUTHORITATIVE'},
                )
            user = await repository.find_by_email(email)
            if user and user.id:
                if (
                    not user.is_email_verified
                    and self.clear_unverified_password_on_link
                ):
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
            elif not self.provision_unknown_identities:
                raise AuthForbiddenException(
                    'Account provisioning is disabled',
                    details={'code': 'PROVISIONING_DISABLED'},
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
            jti = PyUUID(payload['jti'])
            async with self.uow:
                if self.stable_session_id:
                    db_token = await self.uow.auth.find_refresh_token_by_jti(jti)
                    if db_token is not None:
                        await self.uow.auth.revoke_session_family(
                            db_token.user_id, db_token.family_id or db_token.id
                        )
                else:
                    await self.uow.auth.revoke_refresh_token_by_jti(jti)
        except Exception:
            pass

    async def list_active_sessions(self, user_id: PyUUID) -> list[DeviceSession]:
        async with self.uow:
            return await self.uow.auth.list_active_sessions(user_id)

    async def revoke_device_session(self, user_id: PyUUID, session_id: PyUUID) -> bool:
        async with self.uow:
            return await self.uow.auth.revoke_device_session(user_id, session_id)

    def create_access_token(
        self,
        user: User,
        fingerprint: str,
        *,
        sid: str | None = None,
        max_expire_at: datetime | None = None,
    ) -> tuple[str, timedelta]:
        access_expire_delta, access_expire_at, access_issue_at = (
            self.jwt_manager.get_expired_times()
        )
        if max_expire_at is not None and max_expire_at < access_expire_at:
            access_expire_at = max_expire_at
            access_expire_delta = max(timedelta(0), access_expire_at - access_issue_at)
        access_payload = self.jwt_manager.get_access_payload(
            user, fingerprint, access_expire_at, access_issue_at, sid=sid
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
        """Issues a refresh token and records its session row."""
        refresh_token, refresh_expire_delta, _, _ = (
            await self._create_refresh_token_with_session(repository, user, context)
        )
        return refresh_token, refresh_expire_delta

    async def _create_refresh_token_with_session(
        self,
        repository: IAuthRepository,
        user: User,
        context: RequestContext,
        *,
        family_id: PyUUID | None = None,
        session_started_at: datetime | None = None,
    ) -> tuple[str, timedelta, PyUUID, PyUUID | None]:
        """Issues a refresh token and records its session row.

        Takes the repository rather than reaching for one, because it always
        runs inside a scope the caller already opened: the session row has to
        land in the same transaction as the token it belongs to.
        """
        refresh_expire_delta, refresh_expire_at, refresh_issue_at = (
            self.jwt_manager.get_expired_times(is_refresh=True)
        )
        abs_minutes = self.jwt_manager.config.absolute_session_minutes
        origin = session_started_at or refresh_issue_at
        if abs_minutes is not None:
            absolute_deadline = origin + timedelta(minutes=abs_minutes)
            if absolute_deadline < refresh_expire_at:
                refresh_expire_at = absolute_deadline
                refresh_expire_delta = max(
                    timedelta(0), refresh_expire_at - refresh_issue_at
                )

        user_id = cast(PyUUID, user.id)
        needs_family = (
            self.reuse_revocation == 'session_family' or self.stable_session_id
        )
        needs_session_metadata = needs_family or abs_minutes is not None
        resolved_family_id = (family_id or uuid4()) if needs_family else None
        if needs_session_metadata:
            jti = await repository.create_refresh_token_session(
                user_id,
                refresh_expire_at,
                user_agent=context.user_agent,
                forwarded_ip=context.ip,
                device_id=context.device_id,
                family_id=resolved_family_id,
                session_started_at=origin if abs_minutes is not None else None,
            )
        else:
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
        return refresh_token, refresh_expire_delta, jti, resolved_family_id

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

    def _session_error(
        self,
        exc_cls: type[InvalidTokenException],
        original_error: Exception | None = None,
    ) -> NoReturn:
        if self.detailed_session_errors:
            if original_error is not None:
                raise exc_cls() from original_error
            raise exc_cls()
        self._raise_invalid_session(original_error)

    def _raise_invalid_session(
        self, original_error: Exception | None = None
    ) -> NoReturn:
        message = 'Invalid or expired session. Please log in again.'
        if original_error:
            raise InvalidTokenException(message) from original_error
        raise InvalidTokenException(message)
