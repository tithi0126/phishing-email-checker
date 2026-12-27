"""DNS behind one small interface, so tests and samples never touch the network.

A lookup returns a list of answers ([] when the name or record type does not exist) and raises
DNSFailure when no answer could be obtained.
"""
import json


class DNSFailure(Exception):
    pass


class RecordedDNS:
    """Answers from a dictionary: {"name TYPE": [answers] or "FAIL"}. Results are labelled simulated."""

    simulated = True

    def __init__(self, records):
        self.records = {key.lower(): value for key, value in records.items()}

    @classmethod
    def from_file(cls, path):
        with open(path, encoding="utf-8") as handle:
            return cls(json.load(handle))

    def lookup(self, name, rtype):
        answer = self.records.get(f"{name.rstrip('.')} {rtype}".lower(), [])
        if answer == "FAIL":
            raise DNSFailure(f"recorded failure for {name} {rtype}")
        return answer


class LiveDNS:
    """Real DNS. Note that a lookup can tell the owner of a domain that someone is checking it."""

    simulated = False

    def __init__(self, timeout=4.0):
        import dns.resolver
        self._dns = dns
        self._resolver = dns.resolver.Resolver()
        self._resolver.lifetime = timeout

    def lookup(self, name, rtype):
        errors = self._dns.resolver
        try:
            answers = self._resolver.resolve(name, rtype)
        except (errors.NXDOMAIN, errors.NoAnswer):
            return []
        except self._dns.exception.DNSException as error:
            raise DNSFailure(f"{name} {rtype}: {type(error).__name__}") from error
        if rtype == "TXT":
            return [b"".join(r.strings).decode("utf-8", "replace") for r in answers]
        if rtype == "MX":
            return [[r.preference, r.exchange.to_text(True)] for r in answers]
        if rtype == "PTR":
            return [r.target.to_text(True) for r in answers]
        return [r.address for r in answers]
