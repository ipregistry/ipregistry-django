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

from django.core.management.base import BaseCommand, CommandError
from ipregistry import ApiError, IpregistryError

from ipregistry_django import service


class Command(BaseCommand):
    help = (
        "Look up IP addresses with the Ipregistry API. "
        "Without arguments, looks up the public IP of this machine."
    )

    def add_arguments(self, parser):
        parser.add_argument("ips", nargs="*", help="IP addresses to look up.")
        parser.add_argument("--fields", help="Comma-separated field selection.")
        parser.add_argument(
            "--hostname",
            action="store_true",
            help="Resolve the reverse DNS hostname (consumes extra credits).",
        )

    def handle(self, *args, **options):
        lookup_options = {}
        if options["fields"]:
            lookup_options["fields"] = options["fields"]
        if options["hostname"]:
            lookup_options["hostname"] = True

        failures = 0
        try:
            if options["ips"]:
                response = service.batch_lookup_ips(options["ips"], **lookup_options)
                results = response.data
            else:
                results = [service.origin_lookup_ip(**lookup_options).data]
        except IpregistryError as error:
            raise CommandError(str(error)) from error

        for result in results:
            if isinstance(result, ApiError):
                failures += 1
                self.stderr.write(self.style.ERROR(f"error: {result.message}"))
            else:
                self.display(result)

        if failures and failures == len(results):
            raise CommandError("All lookups failed.")

    def display(self, info):
        rows = [
            ("IP", f"{info.ip} ({info.type})" if info.type else info.ip),
        ]
        if info.hostname:
            rows.append(("Hostname", info.hostname))
        location = info.location
        if location is not None:
            place = ", ".join(
                part
                for part in (
                    location.city,
                    location.region.name if location.region else None,
                    location.country.name if location.country else None,
                )
                if part
            )
            if location.country and location.country.code:
                place = f"{place} ({location.country.code})" if place else location.country.code
            if place:
                rows.append(("Location", place))
            if location.latitude is not None and location.longitude is not None:
                rows.append(("Coordinates", f"{location.latitude}, {location.longitude}"))
            if location.in_eu is not None:
                rows.append(("EU member", "yes" if location.in_eu else "no"))
        connection = info.connection
        if connection is not None and (connection.asn or connection.organization):
            asn = f"AS{connection.asn} " if connection.asn else ""
            rows.append(("Connection", f"{asn}{connection.organization or ''}".strip()))
        if info.company is not None and info.company.name:
            rows.append(("Company", info.company.name))
        if info.time_zone is not None and info.time_zone.id:
            rows.append(("Time zone", info.time_zone.id))
        if info.currency is not None and info.currency.code:
            rows.append(("Currency", info.currency.code))
        flags = self.security_flags(info.security)
        if flags:
            rows.append(("Security", ", ".join(flags)))

        width = max(len(label) for label, _ in rows)
        self.stdout.write(self.style.MIGRATE_HEADING(f"--- {info.ip} ---"))
        for label, value in rows:
            self.stdout.write(f"{label.ljust(width)}  {value}")

    @staticmethod
    def security_flags(security) -> list[str]:
        if security is None:
            return []
        labels = {
            "is_abuser": "abuser",
            "is_anonymous": "anonymous",
            "is_attacker": "attacker",
            "is_bogon": "bogon",
            "is_cloud_provider": "cloud provider",
            "is_proxy": "proxy",
            "is_relay": "relay",
            "is_threat": "threat",
            "is_tor": "tor",
            "is_tor_exit": "tor exit",
            "is_vpn": "vpn",
        }
        return [label for field, label in labels.items() if getattr(security, field, None)]
