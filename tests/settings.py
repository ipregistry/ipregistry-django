"""Minimal Django settings for the ipregistry-django test suite."""

ALLOWED_HOSTS = ["*"]

CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
    },
}

DATABASES = {}

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

INSTALLED_APPS = [
    "ipregistry_django",
]

IPREGISTRY = {
    "API_KEY": "test-key",
}

MIDDLEWARE = [
    "ipregistry_django.middleware.IpregistryMiddleware",
]

ROOT_URLCONF = "tests.urls"

SECRET_KEY = "test-secret-key"

STATIC_URL = "/static/"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [__file__.rsplit("/", 1)[0] + "/templates"],
        "OPTIONS": {
            "context_processors": [
                "ipregistry_django.context_processors.ipregistry",
            ],
        },
    },
]

USE_TZ = True
