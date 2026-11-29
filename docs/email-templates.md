# Email templates

The package mails two messages: the email verification code and the password
reset code. Both ship with a plain, neutral HTML default, so emails work out of
the box. You can brand them with a name, or replace the HTML entirely.

## 1. Set your product name

Without a name, the default emails say **"Your Company"**. Pass your own to
each service:

```python
EmailVerificationService(uow=uow, email_provider=mailer, app_name='Acme')
PasswordResetService(
    uow=uow, email_provider=mailer, password_service=pw, app_name='Acme'
)
```

## 2. Use your own HTML

Start from the default and edit it:

```python
from volve_auth.application.email_templates import export_default_templates

export_default_templates('email_templates/')
# wrote email_templates/verification.html and email_templates/password_reset.html
```

Edit the two files (existing files are never overwritten), then load them:

```python
from volve_auth.application.email_templates import EmailTemplates

templates = EmailTemplates.from_directory(
    'email_templates/',
    verification_subject='Confirm your Acme account',
    password_reset_subject='Reset your Acme password',
)

EmailVerificationService(
    uow=uow, email_provider=mailer, app_name='Acme', templates=templates
)
PasswordResetService(
    uow=uow,
    email_provider=mailer,
    password_service=pw,
    app_name='Acme',
    templates=templates,
)
```

If a file is missing from the folder, the packaged default is used for that
email, so you can override only one.

To change the design later, edit the HTML file and redeploy. No code changes
are needed.

## Variables available in the HTML

The files are [Jinja2](https://jinja.palletsprojects.com/) templates with
autoescape on.

| Variable | Meaning |
| :--- | :--- |
| `{{ app_name }}` | Your product name (`Your Company` if unset) |
| `{{ code }}` | The one-time code |
| `{{ link }}` | Button URL, or empty when only the code is sent. Wrap it: `{% if link %}...{% endif %}` |
| `{{ minutes }}` | Minutes until the code expires |

Keep styles inline (as the defaults do): most email clients ignore `<style>`
blocks and external CSS.

## Building the HTML yourself

`EmailTemplates(verification_html=..., password_reset_html=...)` accepts the
markup as strings if you would rather load it from a database or a CMS.
