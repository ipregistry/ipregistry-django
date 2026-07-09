"""
Copyright 2026 Ipregistry (https://ipregistry.co).

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

   https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
"""

import re

from django.conf import settings as django_settings
from django.core.checks import Error, Warning, register

from . import conf

_COUNTRY_CODE_RE = re.compile(r"^[A-Za-z]{2}$")

E001 = "ipregistry.E001"  # unknown setting key
E002 = "ipregistry.E002"  # BLOCK_COUNTRIES and ALLOW_COUNTRIES both set
E003 = "ipregistry.E003"  # invalid country code
E004 = "ipregistry.E004"  # invalid threat signal
E005 = "ipregistry.E005"  # unknown cache alias
W001 = "ipregistry.W001"  # missing API key


@register()
def check_settings(app_configs, **kwargs):
    messages = []
    configured = conf.user_settings()

    for key in sorted(set(configured) - set(conf.DEFAULTS)):
        messages.append(
            Error(
                f"Unknown key {key!r} in the IPREGISTRY setting.",
                hint=f"Valid keys: {', '.join(sorted(conf.DEFAULTS))}.",
                id=E001,
            )
        )

    if not conf.setting("API_KEY"):
        messages.append(
            Warning(
                "No Ipregistry API key configured; lookups will fail (open).",
                hint=(
                    "Set IPREGISTRY['API_KEY'] in your Django settings or the "
                    "IPREGISTRY_API_KEY environment variable. "
                    "Get a key at https://dashboard.ipregistry.co."
                ),
                id=W001,
            )
        )

    if conf.setting("BLOCK_COUNTRIES") and conf.setting("ALLOW_COUNTRIES"):
        messages.append(
            Error(
                "IPREGISTRY['BLOCK_COUNTRIES'] and IPREGISTRY['ALLOW_COUNTRIES'] "
                "are mutually exclusive.",
                hint="Keep the deny-list or the allow-list, not both.",
                id=E002,
            )
        )

    for setting_name in ("ALLOW_COUNTRIES", "BLOCK_COUNTRIES"):
        for code in conf.setting(setting_name):
            if not _COUNTRY_CODE_RE.match(str(code)):
                messages.append(
                    Error(
                        f"Invalid country code {code!r} in IPREGISTRY[{setting_name!r}].",
                        hint="Use ISO 3166-1 alpha-2 codes, e.g. 'US', 'DE'.",
                        id=E003,
                    )
                )

    for signal in conf.setting("BLOCK_THREATS"):
        if str(signal).lower() not in conf.THREAT_SIGNALS:
            messages.append(
                Error(
                    f"Unknown threat signal {signal!r} in IPREGISTRY['BLOCK_THREATS'].",
                    hint=f"Valid signals: {', '.join(conf.THREAT_SIGNALS)}.",
                    id=E004,
                )
            )

    cache_alias = conf.setting("CACHE_ALIAS")
    if conf.setting("CACHE") and cache_alias not in getattr(django_settings, "CACHES", {}):
        messages.append(
            Error(
                f"IPREGISTRY['CACHE_ALIAS'] refers to unknown cache alias {cache_alias!r}.",
                hint="Define it in the CACHES setting or set IPREGISTRY['CACHE'] to False.",
                id=E005,
            )
        )

    return messages
