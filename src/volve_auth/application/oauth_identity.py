from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class OAuthIdentity:
    """What a provider vouches for once an authorization code is redeemed.

    ``email_verified`` must be true only when the provider itself confirmed the
    address belongs to the account holder. It defaults to false: an adapter
    that does not say is treated as unverified, and sign-in with it is
    refused, because linking by an unproven email lets anyone who can set that
    email at the provider take over the local account that owns it.
    """

    account_id: str
    email: str
    name: str | None = None
    access_token: str | None = None
    refresh_token: str | None = None
    id_token: str | None = None
    token_type: str | None = None
    scope: str | None = None
    #: Despite the name, a Unix timestamp (seconds): when the provider access
    #: token expires. The built-in providers add the lifetime to the current time.
    expires_in: int | None = None
    email_verified: bool = False
    hosted_domain: str | None = None

    @property
    def email_authoritative(self) -> bool:
        if not self.email_verified:
            return False
        if self.hosted_domain:
            return True
        lowered = self.email.lower()
        return lowered.endswith('@gmail.com') or lowered.endswith('@googlemail.com')
