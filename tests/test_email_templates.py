from volve_auth.application.email_templates import (
    DEFAULT_APP_NAME,
    EmailTemplates,
    export_default_templates,
    render_password_reset_email,
    render_verification_email,
)


def test_default_name_is_a_neutral_placeholder():
    html = render_verification_email('123456')
    assert DEFAULT_APP_NAME in html
    assert 'volve' not in html.lower()
    assert 'volve' not in render_password_reset_email('123456').lower()


def test_app_name_and_code_are_rendered():
    html = EmailTemplates.default().render_verification(
        '987654', app_name='Acme', minutes=15, link='https://x.test/v?t=1'
    )
    assert 'Acme' in html
    assert '987654' in html
    assert '15 minutes' in html
    assert 'https://x.test/v?t=1' in html


def test_values_are_escaped():
    html = EmailTemplates.default().render_password_reset(
        '1', app_name='<script>alert(1)</script>'
    )
    assert '<script>' not in html


def test_from_directory_overrides_one_and_falls_back_for_the_other(tmp_path):
    (tmp_path / 'verification.html').write_text(
        '<p>{{ app_name }}: {{ code }}</p>', encoding='utf-8'
    )
    templates = EmailTemplates.from_directory(tmp_path, verification_subject='Hello')
    assert templates.render_verification('42', app_name='Acme') == '<p>Acme: 42</p>'
    assert templates.verification_subject == 'Hello'
    assert 'Reset your password' in templates.render_password_reset('42')


def test_export_writes_editable_defaults_without_overwriting(tmp_path):
    written = export_default_templates(tmp_path / 'mail')
    assert {p.name for p in written} == {'verification.html', 'password_reset.html'}

    custom = tmp_path / 'mail' / 'verification.html'
    custom.write_text('mine', encoding='utf-8')
    assert export_default_templates(tmp_path / 'mail') == []
    assert custom.read_text(encoding='utf-8') == 'mine'
