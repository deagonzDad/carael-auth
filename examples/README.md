# Examples

Runnable integrations of every flow: **register, email verification, login,
refresh, logout, forgot/reset password and SSO**.

| File | What it is |
| :--- | :--- |
| `wiring.py` | Mock setup shared by all examples: in-memory storage, a fake mailer and a fake SSO provider |
| `fastapi_app.py` | Reference integration (async) |
| `flask_app.py` | Same flows for Flask (sync) |
| `django_views.py` | Same flows as Django views + `urlpatterns` |

The mock needs no database, mail server or OAuth account, and it forgets
everything on restart. It exists so you can see the flows work, then replace
the three `# REPLACE` parts in `wiring.py` with your own.

## Run it

From this folder:

```bash
uv run --with fastapi --with uvicorn uvicorn fastapi_app:app --reload
# or
uv run --with flask flask --app flask_app run --port 8000
```

Django: put `django_views.py` and `wiring.py` on your path and
`include()` its `urlpatterns`.

## A tour with curl

```bash
H='Content-Type: application/json'
API=http://localhost:8000

# 1. Register. An email with a 6-digit code is "sent".
curl -X POST $API/register -H "$H" \
  -d '{"email":"ada@example.com","password":"correct horse battery"}'

# 2. Read the code from the mock mailbox (dev only).
curl $API/_dev/outbox

# 3. Verify the address, then sign in. -c/-b keep the refresh cookie.
curl -X POST $API/verify-email -H "$H" \
  -d '{"email":"ada@example.com","code":"123456"}'
curl -c jar -X POST $API/login -H "$H" \
  -d '{"email":"ada@example.com","password":"correct horse battery"}'

# 4. Renew the access token with the cookie, then sign out.
# Endpoints that use the cookie need X-Requested-With (a CSRF guard).
X='X-Requested-With: XMLHttpRequest'
curl -b jar -c jar -X POST $API/refresh -H "$X"
curl -b jar -X POST $API/logout -H "$X"

# 5. Forgot password: request a code, read it in /_dev/outbox, reset.
curl -X POST $API/password/forgot -H "$H" -d '{"email":"ada@example.com"}'
curl -X POST $API/password/reset -H "$H" \
  -d '{"email":"ada@example.com","code":"123456","new_password":"a-new-password-1"}'

# 6. Signed in with SSO (no password)? Set one with an emailed code.
#    A password login for such an account answers PASSWORD_NOT_SET.
curl -X POST $API/password/set/request -H "Authorization: Bearer $ACCESS"
curl -X POST $API/password/set -H "$H" -H "Authorization: Bearer $ACCESS" \
  -d '{"code":"123456","new_password":"a-new-password-1"}'
```

The mailed link flow works the same way: your frontend page reads `?token=`
from the link and posts it to `/verify-email/link` or, with `new_password`,
to `/password/reset`.

### SSO

```bash
# Opens the provider's consent URL and sets the oauth_state cookie.
curl -i -c jar $API/oauth/github/start
```

In a browser the provider sends the user back to
`/oauth/github/callback?code=...&state=...`. The route checks the state against
the cookie, signs the user in, sets the refresh cookie and redirects to your
frontend (`AuthConfig.frontend_url` + `oauth_frontend_path`). The page then calls
`POST /refresh` to get its access token, so no token is ever put in a URL.

If the user cancels at the provider, the callback redirects to the frontend with
`?status=cancelled` instead of failing.

The mock provider is named `github` and accepts the code `demo-code`.

## Native, mobile and desktop apps (Flutter, React Native, Electron, Tauri)

These clients have no browser cookie jar, and a webview on `tauri://` or
`file://` handles cookies unpredictably, so they use **token mode**: send
`X-Auth-Mode: token` on `/login` and `/refresh`.

```bash
curl -X POST $API/login -H "$H" -H 'X-Auth-Mode: token' \
  -d '{"email":"ada@example.com","password":"correct horse battery"}'
# -> {"access_token", "refresh_token", "expire_in", "refresh_expire_in"}

curl -X POST $API/refresh -H "$H" -H 'X-Auth-Mode: token' \
  -d '{"refresh_token":"<the one you stored>"}'
# -> a new pair; the old refresh token is now spent

curl -X POST $API/logout -H "$H" -H 'X-Auth-Mode: token' \
  -d '{"refresh_token":"<the one you stored>"}'
```

* The refresh token is rotated on every call: always store the new one. Using a
  spent token ends every session of that account.
* Keep it in secure storage (iOS Keychain, Android Keystore, the OS credential
  store on desktop), never in plain preferences. Web apps should keep using the
  default cookie mode, where JavaScript cannot read the token.
* Token mode needs no `X-Requested-With` header: that guard exists for cookies,
  which a browser sends by itself. A token in the body is not sent by itself.
* SSO for native apps has its own flow, below.

### SSO from a native app (mobile and desktop)

The provider redirect ends in the system browser, so the app cannot read
cookies or a response body from it. The app opens the browser, gets a one-time
code back through a redirect it listens on, and trades the code for tokens. PKCE
binds the code to the app that asked, so another app that intercepts the
redirect cannot use it.

1. The app makes a random `code_verifier` (43 to 128 characters of
   `A-Za-z0-9-._~`) and `code_challenge = base64url(sha256(verifier))`, no padding.
2. It opens the **system browser** (not an embedded web view) at
   `GET /oauth/<provider>/start?redirect_uri=<uri>&code_challenge=<challenge>`.
3. After the provider login, the callback redirects to `<uri>?code=<one-time>`
   (or `<uri>?error=cancelled`). No token is in the URL.
4. The app posts the code and its verifier within 60 seconds:

```bash
curl -s -X POST $API/oauth/exchange -H 'Content-Type: application/json' \
  -d '{"code": "<one-time>", "code_verifier": "<the verifier>"}'
# {"access_token": "...", "refresh_token": "...", "expire_in": ..., "refresh_expire_in": ...}
```

Register the redirect URIs your apps use in `AuthConfig.native_redirect_uris`. Native SSO is off while the list is empty, and any other
`redirect_uri` is refused at `/start` and again at the callback. Matching is
exact, except that a loopback address such as `http://127.0.0.1/oauth` accepts
any port, for desktop apps that listen on a free one. Prefer a claimed `https`
link or a reverse-domain scheme (`com.acme.app:/oauth`) on mobile.

A code works once. A wrong verifier spends it, so a stolen code cannot be
retried. Rate-limit `/oauth/exchange` like your other token endpoints.

## Moving from the mock to production

1. **Storage:** replace `StubUnitOfWork` with a unit of work whose `auth`,
   `email_otp`, `password_reset`, `consumer_otp` and `exchange_code` attributes
   are repositories
   over your own tables (see "Bring your own storage" in the main README). The
   `volve_auth.testing` contracts let you test them.
2. **Email:** implement `IEmailProvider.send_email(recipient, subject, body)` for
   your mail service. Branding and HTML: [../docs/email-templates.md](../docs/email-templates.md).
3. **SSO:** implement `IOauthProvider` (`begin(state)` returns the consent URL,
   `complete(code)` returns an `OAuthIdentity`) once per provider and register
   each on the `OauthProviderRegistry`.
4. **Secrets and cookies:** load long random JWT keys from your secret store or environment and
   keep `cookie_secure=True` behind HTTPS.
5. **Refresh rotation:** implement `revoke_refresh_token_by_jti` as one atomic
   `UPDATE ... WHERE jti = :jti AND revoked_at IS NULL` that returns whether it
   changed a row. `SessionRepositoryContract` checks it.
6. **Exchange codes:** `IExchangeCodeRepository.consume` must remove and return
   the row in one step (`DELETE ... RETURNING`, `GETDEL`), so a code cannot be
   redeemed twice. `ExchangeCodeRepositoryContract` checks it. Call
   `purge_expired` from a scheduled job.
7. **Delete** the `/_dev/outbox` route.
