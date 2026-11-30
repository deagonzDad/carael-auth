"""Behavior every repository backend must show, whatever it stores data in.

Fixtures the subclass provides:

``user_id``       a UUID the backend already holds as a user
``sessions``      an :class:`ISessionRepository`
``accounts``      an :class:`IAccountRepository`
``email_otps``    an :class:`IEmailOtpRepository`
``exchange_codes`` an :class:`IExchangeCodeRepository`

Each fixture is function-scoped and backed by isolated storage, so a test never
sees another's rows. Tests are ``async`` and need an asyncio-aware pytest.
"""

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from volve_auth.application.ports import IEmailOtpRepository, IExchangeCodeRepository
from volve_auth.application.repositories import (
    IAccountRepository,
    ISessionRepository,
    IUserRepository,
)
from volve_auth.domain.models import EmailOtp, ExchangeCode, User

HOUR = timedelta(hours=1)


def _later() -> datetime:
    return datetime.now(UTC) + HOUR


class SessionRepositoryContract:
    async def test_a_created_session_can_be_found_by_its_id(
        self, sessions: ISessionRepository, user_id: UUID
    ) -> None:
        jti = await sessions.create_refresh_token_session(
            user_id, _later(), user_agent='agent', device_id='d1'
        )

        token = await sessions.find_refresh_token_by_jti(jti)

        assert token is not None
        assert token.user_id == user_id
        assert token.revoked_at is None

    async def test_an_unknown_id_finds_nothing(
        self, sessions: ISessionRepository
    ) -> None:
        assert await sessions.find_refresh_token_by_jti(uuid4()) is None

    async def test_revoking_one_session_marks_it_revoked(
        self, sessions: ISessionRepository, user_id: UUID
    ) -> None:
        jti = await sessions.create_refresh_token_session(user_id, _later())

        await sessions.revoke_refresh_token_by_jti(jti)

        token = await sessions.find_refresh_token_by_jti(jti)
        assert token is not None and token.revoked_at is not None

    async def test_a_session_is_revoked_by_exactly_one_caller(
        self, sessions: ISessionRepository, user_id: UUID
    ) -> None:
        jti = await sessions.create_refresh_token_session(user_id, _later())

        assert await sessions.revoke_refresh_token_by_jti(jti) is True
        assert await sessions.revoke_refresh_token_by_jti(jti) is False
        assert await sessions.revoke_refresh_token_by_jti(uuid4()) is False

    async def test_revoking_all_ends_every_live_session(
        self, sessions: ISessionRepository, user_id: UUID
    ) -> None:
        for _ in range(2):
            await sessions.create_refresh_token_session(user_id, _later())

        await sessions.revoke_all_user_tokens(user_id)

        assert await sessions.list_active_sessions(user_id) == []

    async def test_revoking_others_keeps_only_the_named_session(
        self, sessions: ISessionRepository, user_id: UUID
    ) -> None:
        keep = await sessions.create_refresh_token_session(user_id, _later())
        other = await sessions.create_refresh_token_session(user_id, _later())

        await sessions.revoke_other_user_tokens(user_id, keep)

        kept = await sessions.find_refresh_token_by_jti(keep)
        dropped = await sessions.find_refresh_token_by_jti(other)
        assert kept is not None and kept.revoked_at is None
        assert dropped is not None and dropped.revoked_at is not None

    async def test_active_sessions_skip_revoked_and_expired_ones(
        self, sessions: ISessionRepository, user_id: UUID
    ) -> None:
        live = await sessions.create_refresh_token_session(user_id, _later())
        revoked = await sessions.create_refresh_token_session(user_id, _later())
        await sessions.create_refresh_token_session(user_id, datetime.now(UTC) - HOUR)
        await sessions.revoke_refresh_token_by_jti(revoked)

        active = await sessions.list_active_sessions(user_id)

        assert [session.id for session in active] == [live]

    async def test_a_device_session_is_revoked_once_and_only_by_its_owner(
        self, sessions: ISessionRepository, user_id: UUID
    ) -> None:
        jti = await sessions.create_refresh_token_session(user_id, _later())

        assert await sessions.revoke_device_session(uuid4(), jti) is False
        assert await sessions.revoke_device_session(user_id, jti) is True
        assert await sessions.revoke_device_session(user_id, jti) is False

    async def test_the_session_of_a_client_is_found_by_agent_and_device(
        self, sessions: ISessionRepository, user_id: UUID
    ) -> None:
        mine = await sessions.create_refresh_token_session(
            user_id, _later(), user_agent='agent', device_id='d1'
        )
        await sessions.create_refresh_token_session(
            user_id, _later(), user_agent='agent', device_id='d2'
        )

        assert await sessions.find_session_by_client(user_id, 'agent', 'd1') == mine
        assert await sessions.find_session_by_client(user_id, 'agent', None) is None

    async def test_a_client_without_a_device_matches_a_session_without_one(
        self, sessions: ISessionRepository, user_id: UUID
    ) -> None:
        jti = await sessions.create_refresh_token_session(
            user_id, _later(), user_agent='agent'
        )

        assert await sessions.find_session_by_client(user_id, 'agent', None) == jti

    async def test_session_family_id_is_persisted_and_revoked_together(
        self, sessions: ISessionRepository, user_id: UUID
    ) -> None:
        fam_a = uuid4()
        fam_b = uuid4()
        a1 = await sessions.create_refresh_token_session(
            user_id, _later(), family_id=fam_a
        )
        a2 = await sessions.create_refresh_token_session(
            user_id, _later(), family_id=fam_a
        )
        b1 = await sessions.create_refresh_token_session(
            user_id, _later(), family_id=fam_b
        )

        token_a1 = await sessions.find_refresh_token_by_jti(a1)
        assert token_a1 is not None and token_a1.family_id == fam_a

        await sessions.revoke_session_family(user_id, fam_a)

        revoked_a1 = await sessions.find_refresh_token_by_jti(a1)
        revoked_a2 = await sessions.find_refresh_token_by_jti(a2)
        live_b1 = await sessions.find_refresh_token_by_jti(b1)
        assert revoked_a1 is not None and revoked_a1.revoked_at is not None
        assert revoked_a2 is not None and revoked_a2.revoked_at is not None
        assert live_b1 is not None and live_b1.revoked_at is None

    async def test_is_session_active_tracks_jti_and_family_revocation(
        self, sessions: ISessionRepository, user_id: UUID
    ) -> None:
        fam = uuid4()
        jti = await sessions.create_refresh_token_session(
            user_id, _later(), family_id=fam
        )

        assert await sessions.is_session_active(user_id, jti) is True
        assert await sessions.is_session_active(user_id, fam) is True

        await sessions.revoke_session_family(user_id, fam)

        assert await sessions.is_session_active(user_id, jti) is False
        assert await sessions.is_session_active(user_id, fam) is False


class UserRepositoryContract:
    async def test_must_change_password_flag_round_trips(
        self, users: IUserRepository
    ) -> None:
        saved = await users.save(
            User(
                email='rotate@example.test',
                password='hash',
                must_change_password=True,
            )
        )
        assert saved.id is not None

        found = await users.find_by_id(saved.id)
        assert found is not None
        assert found.must_change_password is True


class AccountRepositoryContract:
    async def test_a_linked_account_is_found_by_provider_and_id(
        self, accounts: IAccountRepository, user_id: UUID
    ) -> None:
        await accounts.link_oauth_account(user_id, 'github', 'gh-1')

        found = await accounts.find_account_by_provider('github', 'gh-1')

        assert found is not None and found.user_id == user_id

    async def test_an_unknown_identity_finds_nothing(
        self, accounts: IAccountRepository
    ) -> None:
        assert await accounts.find_account_by_provider('github', 'nope') is None

    async def test_linking_again_updates_the_same_identity(
        self, accounts: IAccountRepository, user_id: UUID
    ) -> None:
        await accounts.link_oauth_account(user_id, 'google', 'g-1', access_token='old')
        await accounts.link_oauth_account(user_id, 'google', 'g-1', access_token='new')

        found = await accounts.find_account_by_provider('google', 'g-1')
        assert found is not None and found.access_token == 'new'
        assert len(await accounts.list_user_accounts(user_id)) == 1

    async def test_a_user_lists_every_provider_it_linked(
        self, accounts: IAccountRepository, user_id: UUID
    ) -> None:
        await accounts.link_oauth_account(user_id, 'google', 'g-1')
        await accounts.link_oauth_account(user_id, 'github', 'gh-1')

        providers = {a.provider for a in await accounts.list_user_accounts(user_id)}

        assert providers == {'google', 'github'}


class EmailOtpRepositoryContract:
    @staticmethod
    def _otp(
        email: str = 'a@example.test',
        *,
        code_hash: str = 'h' * 64,
        link_token_hash: str | None = None,
        expires_at: datetime | None = None,
    ) -> EmailOtp:
        return EmailOtp(
            email=email,
            code_hash=code_hash,
            expires_at=expires_at or _later(),
            link_token_hash=link_token_hash,
        )

    async def test_an_issued_code_is_found_by_its_email(
        self, email_otps: IEmailOtpRepository
    ) -> None:
        await email_otps.issue(self._otp())

        found = await email_otps.find_by_email('a@example.test')

        assert found is not None and found.attempts == 0

    async def test_issuing_again_replaces_the_row_and_resets_attempts(
        self, email_otps: IEmailOtpRepository
    ) -> None:
        await email_otps.issue(self._otp())
        await email_otps.increment_attempts('a@example.test')

        await email_otps.issue(self._otp(code_hash='n' * 64))

        found = await email_otps.find_by_email('a@example.test')
        assert found is not None
        assert (found.code_hash, found.attempts) == ('n' * 64, 0)

    async def test_attempts_count_up_and_an_unknown_key_reports_none(
        self, email_otps: IEmailOtpRepository
    ) -> None:
        await email_otps.issue(self._otp())

        assert await email_otps.increment_attempts('a@example.test') == 1
        assert await email_otps.increment_attempts('a@example.test') == 2
        assert await email_otps.increment_attempts('missing@example.test') is None

    async def test_a_code_is_deleted_once(
        self, email_otps: IEmailOtpRepository
    ) -> None:
        await email_otps.issue(self._otp())

        assert await email_otps.delete_by_email('a@example.test') is True
        assert await email_otps.delete_by_email('a@example.test') is False
        assert await email_otps.find_by_email('a@example.test') is None

    async def test_the_link_token_redeems_the_same_row(
        self, email_otps: IEmailOtpRepository
    ) -> None:
        await email_otps.issue(self._otp(link_token_hash='l' * 64))

        found = await email_otps.find_by_link_token_hash('l' * 64)

        assert found is not None and found.email == 'a@example.test'
        assert await email_otps.find_by_link_token_hash('x' * 64) is None

    async def test_purging_removes_only_expired_rows(
        self, email_otps: IEmailOtpRepository
    ) -> None:
        await email_otps.issue(
            self._otp('old@example.test', expires_at=datetime.now(UTC) - HOUR)
        )
        await email_otps.issue(self._otp('live@example.test'))

        removed = await email_otps.purge_expired()

        assert removed == 1
        assert await email_otps.find_by_email('old@example.test') is None
        assert await email_otps.find_by_email('live@example.test') is not None


class ExchangeCodeRepositoryContract:
    @staticmethod
    def _code(digest: str, user_id: UUID, *, expires_at: datetime | None = None):
        return ExchangeCode(
            code_hash=digest,
            user_id=user_id,
            code_challenge='c' * 43,
            expires_at=expires_at or _later(),
        )

    async def test_a_code_is_returned_once_and_then_gone(
        self, exchange_codes: IExchangeCodeRepository, user_id: UUID
    ) -> None:
        await exchange_codes.issue(self._code('h1', user_id))

        first = await exchange_codes.consume('h1')
        assert first is not None and first.user_id == user_id
        assert await exchange_codes.consume('h1') is None

    async def test_consuming_an_unknown_code_returns_none(
        self, exchange_codes: IExchangeCodeRepository
    ) -> None:
        assert await exchange_codes.consume('missing') is None

    async def test_purge_expired_removes_only_expired_codes(
        self, exchange_codes: IExchangeCodeRepository, user_id: UUID
    ) -> None:
        past = datetime.now(UTC) - HOUR
        await exchange_codes.issue(self._code('old', user_id, expires_at=past))
        await exchange_codes.issue(self._code('new', user_id))

        assert await exchange_codes.purge_expired() == 1
        assert await exchange_codes.consume('old') is None
        assert await exchange_codes.consume('new') is not None
