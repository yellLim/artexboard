# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""artexboard settings; deployment values come from the environment (see .env.example)."""

import os
from pathlib import Path
from urllib.parse import urlsplit

from django.core.exceptions import ImproperlyConfigured, ValidationError
from django.core.validators import validate_email
from django.utils.csp import CSP

from .env import env_bool, env_int, env_list, env_required, env_str, load_env_file

BASE_DIR = Path(__file__).resolve().parent.parent
load_env_file(BASE_DIR / '.env')

SECRET_KEY = env_required('ARTEXBOARD_SECRET_KEY')
DEBUG = env_bool('ARTEXBOARD_DEBUG', False)
ALLOWED_HOSTS = env_list('ARTEXBOARD_ALLOWED_HOSTS', ['127.0.0.1', 'localhost'] if DEBUG else [])
CSRF_TRUSTED_ORIGINS = env_list('ARTEXBOARD_CSRF_TRUSTED_ORIGINS')

INSTALLED_APPS = [
    'config.apps.BoardAdminConfig',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    'core',
    'audit',
    'accounts',
    'artex',
    'engagements',
    'runs',
    'reports',
    'search',
    'scheduler',
    'llm',
    'console',
]

MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'django.middleware.csp.ContentSecurityPolicyMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'accounts.middleware.SecondFactorMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
]

ROOT_URLCONF = 'config.urls'
TEST_RUNNER = 'config.testing.Runner'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [BASE_DIR / 'templates'],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
                'core.context.board',
            ],
        },
    },
]

WSGI_APPLICATION = 'config.wsgi.application'

# Runtime data: database, evidence packages, rendered reports. Private to the service user.
DATA_DIR = Path(env_str('ARTEXBOARD_DATA_DIR', str(BASE_DIR / 'data')))
DATA_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
DB_PATH = Path(env_str('ARTEXBOARD_DB_PATH', str(DATA_DIR / 'db.sqlite3')))
# SQLite creates the file under the umask and gives its -wal and -shm files the same mode, so make it 0600 first.
os.close(os.open(DB_PATH, os.O_CREAT | os.O_RDWR, 0o600))
os.chmod(DB_PATH, 0o600)
DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.sqlite3',
        'NAME': DB_PATH,
        # The daemon and the web process write the same file.
        'OPTIONS': {'timeout': 30, 'transaction_mode': 'IMMEDIATE', 'init_command': 'PRAGMA journal_mode=WAL;'},
    },
}

AUTH_PASSWORD_VALIDATORS = [
    {'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator'},
    {'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator', 'OPTIONS': {'min_length': 12}},
    {'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator'},
    {'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator'},
]

LANGUAGE_CODE = 'en-gb'
TIME_ZONE = 'Europe/London'
USE_I18N = True
USE_TZ = True

STATIC_URL = 'static/'
STATIC_ROOT = Path(env_str('ARTEXBOARD_STATIC_ROOT', str(BASE_DIR / 'staticfiles')))
DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'
FILE_UPLOAD_PERMISSIONS = 0o600
FILE_UPLOAD_DIRECTORY_PERMISSIONS = 0o700

LOGIN_URL = 'accounts:login'
SESSION_COOKIE_AGE = 8 * 3600
SESSION_EXPIRE_AT_BROWSER_CLOSE = True
CSRF_COOKIE_HTTPONLY = True

HTTPS = env_bool('ARTEXBOARD_HTTPS', not DEBUG)
SECURE_SSL_REDIRECT = HTTPS
SESSION_COOKIE_SECURE = HTTPS
CSRF_COOKIE_SECURE = HTTPS
SECURE_HSTS_SECONDS = env_int('ARTEXBOARD_HSTS_SECONDS', 31_536_000 if HTTPS else 0)
BEHIND_PROXY = env_bool('ARTEXBOARD_BEHIND_PROXY', False)
if BEHIND_PROXY:
    SECURE_PROXY_SSL_HEADER = ('HTTP_X_FORWARDED_PROTO', 'https')
# Pages load nothing inline and nothing from elsewhere. Reports set their own, stricter policy.
SECURE_CSP = {
    'default-src': [CSP.NONE], 'script-src': [CSP.SELF], 'style-src': [CSP.SELF], 'img-src': [CSP.SELF, 'data:'],
    'font-src': [CSP.SELF], 'connect-src': [CSP.SELF], 'form-action': [CSP.SELF], 'frame-ancestors': [CSP.NONE],
    'base-uri': [CSP.NONE], 'object-src': [CSP.NONE],
}

# Sign-in. Two-step verification (an authenticator app) is required unless turned off.
REQUIRE_2FA = env_bool('ARTEXBOARD_REQUIRE_2FA', True)
PASSWORD_LOGIN = env_bool('ARTEXBOARD_PASSWORD_LOGIN', True)
LOGIN_MAX_FAILURES = env_int('ARTEXBOARD_LOGIN_MAX_FAILURES', 5)
LOGIN_LOCKOUT_MINUTES = env_int('ARTEXBOARD_LOGIN_LOCKOUT_MINUTES', 15)
if LOGIN_MAX_FAILURES < 1 or LOGIN_LOCKOUT_MINUTES < 1:
    raise ImproperlyConfigured('ARTEXBOARD_LOGIN_MAX_FAILURES and ARTEXBOARD_LOGIN_LOCKOUT_MINUTES must be 1 or more.')
# Single sign-on with OpenID Connect; off while the issuer is empty.
OIDC_ISSUER = env_str('ARTEXBOARD_OIDC_ISSUER')
OIDC_CLIENT_ID = env_str('ARTEXBOARD_OIDC_CLIENT_ID')
OIDC_CLIENT_SECRET = env_str('ARTEXBOARD_OIDC_CLIENT_SECRET')
OIDC_NAME = env_str('ARTEXBOARD_OIDC_NAME', 'single sign-on')
OIDC_USERNAME_CLAIM = env_str('ARTEXBOARD_OIDC_USERNAME_CLAIM', 'email')
if OIDC_ISSUER and not (OIDC_CLIENT_ID and OIDC_CLIENT_SECRET):
    raise ImproperlyConfigured('Single sign-on needs ARTEXBOARD_OIDC_CLIENT_ID and ARTEXBOARD_OIDC_CLIENT_SECRET.')
if not PASSWORD_LOGIN and not OIDC_ISSUER:
    raise ImproperlyConfigured('ARTEXBOARD_PASSWORD_LOGIN=false needs single sign-on (ARTEXBOARD_OIDC_ISSUER).')
# Email, for password resets; off while the host is empty. "console" prints messages instead of sending them.
EMAIL_HOST = env_str('ARTEXBOARD_EMAIL_HOST')
if EMAIL_HOST == 'console':
    EMAIL_BACKEND = 'django.core.mail.backends.console.EmailBackend'
EMAIL_PORT = env_int('ARTEXBOARD_EMAIL_PORT', 587)
EMAIL_HOST_USER = env_str('ARTEXBOARD_EMAIL_USER')
EMAIL_HOST_PASSWORD = env_str('ARTEXBOARD_EMAIL_PASSWORD')
EMAIL_SECURITY = env_str('ARTEXBOARD_EMAIL_SECURITY', 'starttls')
if EMAIL_SECURITY not in ('starttls', 'tls', 'none'):
    raise ImproperlyConfigured('ARTEXBOARD_EMAIL_SECURITY must be starttls, tls or none.')
EMAIL_USE_TLS = EMAIL_SECURITY == 'starttls'
EMAIL_USE_SSL = EMAIL_SECURITY == 'tls'
EMAIL_TIMEOUT = 10
DEFAULT_FROM_EMAIL = env_str('ARTEXBOARD_EMAIL_FROM', 'artexboard@localhost')
PASSWORD_RESET_TIMEOUT = 3600
# Who is emailed when something new waits on a person; off while empty. Links in those emails start with SITE_URL.
NOTIFY_EMAILS = env_list('ARTEXBOARD_NOTIFY_EMAILS')
for _address in NOTIFY_EMAILS:
    try:
        validate_email(_address)
    except ValidationError:
        raise ImproperlyConfigured(f'ARTEXBOARD_NOTIFY_EMAILS: {_address!r} is not an email address.') from None
if NOTIFY_EMAILS and not EMAIL_HOST:
    raise ImproperlyConfigured('ARTEXBOARD_NOTIFY_EMAILS needs ARTEXBOARD_EMAIL_HOST.')
SITE_URL = env_str('ARTEXBOARD_SITE_URL').rstrip('/')
_site = urlsplit(SITE_URL)
if SITE_URL and (_site.scheme not in ('https', 'http') or not _site.hostname or _site.query or _site.fragment):
    raise ImproperlyConfigured('ARTEXBOARD_SITE_URL must be the address the board is served at, such as '
                               'https://board.example.com.')

# ARTEX, until an address is saved on the ARTEX page. Reads need the URL and password; writes
# also need the server version on the allow-list.
ARTEX_URL = env_str('ARTEXBOARD_ARTEX_URL')
ARTEX_PASSWORD = env_str('ARTEXBOARD_ARTEX_PASSWORD')
ARTEX_ALLOWED_VERSIONS = env_list('ARTEXBOARD_ALLOWED_VERSIONS')
ARTEX_ALLOW_INSECURE_HTTP = env_bool('ARTEXBOARD_ALLOW_INSECURE_HTTP', False)
# The ARTEX password saved on the ARTEX page: mode 600, never in the database.
ARTEX_SECRET_FILE = DATA_DIR / 'artex-secret.json'
# Hash-chained log of every control action, kept outside the database.
AUDIT_LOG = Path(env_str('ARTEXBOARD_AUDIT_LOG', str(DATA_DIR / 'audit.jsonl')))
# Absolute path of artex-evidence-verify; empty skips offline verification.
EVIDENCE_VERIFIER = env_str('ARTEXBOARD_EVIDENCE_VERIFIER')
if EVIDENCE_VERIFIER and not Path(EVIDENCE_VERIFIER).is_absolute():
    raise ImproperlyConfigured('ARTEXBOARD_EVIDENCE_VERIFIER must be an absolute path.')

# Time zone of dates printed in reports (the cover's inspection date).
REPORT_TIME_ZONE = env_str('ARTEXBOARD_REPORT_TIME_ZONE', 'Asia/Seoul')

# Report template directory (template.json plus report.md, report.html and/or report.docx); empty uses the built-in.
REPORT_TEMPLATE_DIR = env_str('ARTEXBOARD_REPORT_TEMPLATE_DIR')
if REPORT_TEMPLATE_DIR and not Path(REPORT_TEMPLATE_DIR).is_absolute():
    raise ImproperlyConfigured('ARTEXBOARD_REPORT_TEMPLATE_DIR must be an absolute path.')
# Sections of ARTEX's finding report a final report needs (see reports.snapshot.PARTS); empty requires none.
REPORT_REQUIRED_SECTIONS = env_list('ARTEXBOARD_REPORT_REQUIRED_SECTIONS', ('evidence', 'reproduction', 'remediation'))
# Who management commands act as; the pages use the signed-in user.
ACTOR = env_str('ARTEXBOARD_ACTOR', env_str('USER'))

LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'formatters': {'plain': {'format': '{asctime} {levelname} {name}: {message}', 'style': '{'}},
    'handlers': {'console': {'class': 'logging.StreamHandler', 'formatter': 'plain'}},
    'root': {'handlers': ['console'], 'level': env_str('ARTEXBOARD_LOG_LEVEL', 'INFO')},
}
