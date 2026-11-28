"""Transactional email HTML: a neutral default that a host can replace.

The default markup ships as ``templates/verification.html`` and
``templates/password_reset.html`` next to this module. Both are plain Jinja2
and receive ``app_name``, ``code``, ``link`` (``None`` when the email carries
only the code) and ``minutes``. A host brands the emails by passing
``app_name`` to the services, or replaces the markup entirely with
:meth:`EmailTemplates.from_directory`.
"""

from __future__ import annotations

from dataclasses import dataclass
from importlib import resources
from pathlib import Path

from jinja2 import Environment

#: Shown when the host never names its product. Deliberately a placeholder.
DEFAULT_APP_NAME = 'Your Company'

VERIFICATION_FILE = 'verification.html'
PASSWORD_RESET_FILE = 'password_reset.html'

DEFAULT_VERIFICATION_SUBJECT = 'Your verification code'
DEFAULT_PASSWORD_RESET_SUBJECT = 'Reset your password'

# Autoescape is on so a value interpolated into the markup can never inject
# HTML, whatever the caller passes in.
_env = Environment(autoescape=True)


def _default_source(filename: str) -> str:
    assert __package__ is not None
    return (
        resources.files(__package__)
        .joinpath('templates', filename)
        .read_text(encoding='utf-8')
    )


@dataclass(frozen=True, slots=True)
class EmailTemplates:
    """The markup and subject lines the auth services mail."""

    verification_html: str
    password_reset_html: str
    verification_subject: str = DEFAULT_VERIFICATION_SUBJECT
    password_reset_subject: str = DEFAULT_PASSWORD_RESET_SUBJECT

    @classmethod
    def default(cls) -> EmailTemplates:
        return cls(
            verification_html=_default_source(VERIFICATION_FILE),
            password_reset_html=_default_source(PASSWORD_RESET_FILE),
        )

    @classmethod
    def from_directory(
        cls,
        directory: str | Path,
        *,
        verification_subject: str = DEFAULT_VERIFICATION_SUBJECT,
        password_reset_subject: str = DEFAULT_PASSWORD_RESET_SUBJECT,
    ) -> EmailTemplates:
        """Load ``verification.html`` and ``password_reset.html`` from a folder.

        A file that is missing falls back to the packaged default, so a host
        can override one email and keep the other.
        """
        folder = Path(directory)

        def load(filename: str) -> str:
            path = folder / filename
            if path.is_file():
                return path.read_text(encoding='utf-8')
            return _default_source(filename)

        return cls(
            verification_html=load(VERIFICATION_FILE),
            password_reset_html=load(PASSWORD_RESET_FILE),
            verification_subject=verification_subject,
            password_reset_subject=password_reset_subject,
        )

    def render_verification(
        self,
        code: str,
        app_name: str | None = None,
        minutes: int = 10,
        link: str | None = None,
    ) -> str:
        return _env.from_string(self.verification_html).render(
            code=code,
            app_name=app_name or DEFAULT_APP_NAME,
            minutes=minutes,
            link=link,
        )

    def render_password_reset(
        self,
        code: str,
        app_name: str | None = None,
        minutes: int = 10,
        link: str | None = None,
    ) -> str:
        return _env.from_string(self.password_reset_html).render(
            code=code,
            app_name=app_name or DEFAULT_APP_NAME,
            minutes=minutes,
            link=link,
        )


def export_default_templates(directory: str | Path) -> list[Path]:
    """Copy the default HTML into ``directory`` so a host can edit it.

    Existing files are left untouched. Returns the paths that were written.
    """
    folder = Path(directory)
    folder.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for filename in (VERIFICATION_FILE, PASSWORD_RESET_FILE):
        target = folder / filename
        if target.exists():
            continue
        target.write_text(_default_source(filename), encoding='utf-8')
        written.append(target)
    return written


def render_verification_email(
    code: str,
    app_name: str | None = None,
    minutes: int = 10,
    link: str | None = None,
) -> str:
    return EmailTemplates.default().render_verification(
        code, app_name=app_name, minutes=minutes, link=link
    )


def render_password_reset_email(
    code: str,
    app_name: str | None = None,
    minutes: int = 10,
    link: str | None = None,
) -> str:
    return EmailTemplates.default().render_password_reset(
        code, app_name=app_name, minutes=minutes, link=link
    )
