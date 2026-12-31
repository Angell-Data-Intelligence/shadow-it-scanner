import hashlib
import hmac
import json
import os
import secrets
import time
from datetime import datetime, timezone

import dns.exception
import dns.resolver

CHALLENGE_TTL_SECONDS = 86400
VERIFIED_TTL_SECONDS = 86400
DNS_PREFIX = "_adi-verify"


def get_allowlisted_domains() -> set[str]:
    raw = os.getenv("SCAN_ALLOWLIST_DOMAINS", "")
    return {item.strip().lower().rstrip(".") for item in raw.split(",") if item.strip()}


def is_demo_allowlisted(domain: str, provided_api_key: str | None) -> bool:
    expected_key = os.getenv("INTERNAL_API_KEY")
    if not expected_key or not provided_api_key:
        return False
    if not hmac.compare_digest(provided_api_key, expected_key):
        return False
    return domain.lower().rstrip(".") in get_allowlisted_domains()


def issue_dns_challenge(redis_client, domain: str) -> dict:
    token = secrets.token_urlsafe(24)
    record_name = f"{DNS_PREFIX}.{domain}"
    expected_value = f"adi-verify={token}"
    if redis_client:
        redis_client.set(
            f"adi:dns_challenge:{domain}",
            expected_value,
            ex=CHALLENGE_TTL_SECONDS,
        )
    return {
        "domain": domain,
        "record_type": "TXT",
        "record_name": record_name,
        "expected_value": expected_value,
        "expires_in_seconds": CHALLENGE_TTL_SECONDS,
    }


def verify_dns_txt_ownership(redis_client, domain: str) -> tuple[bool, str]:
    cache_key = f"adi:dns_verified:{domain}"
    if redis_client and redis_client.get(cache_key):
        return True, "cached_dns_txt"

    expected_value = None
    if redis_client:
        raw_val = redis_client.get(f"adi:dns_challenge:{domain}")
        if raw_val:
            expected_value = raw_val.decode() if isinstance(raw_val, bytes) else str(raw_val)

    if not expected_value:
        return False, "missing_challenge"

    resolver = dns.resolver.Resolver()
    resolver.lifetime = 4.0
    resolver.timeout = 2.0

    record_name = f"{DNS_PREFIX}.{domain}"
    try:
        answers = resolver.resolve(record_name, "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
        return False, "dns_lookup_failed"
    except Exception:
        return False, "dns_error"

    found_values = []
    for rdata in answers:
        joined = "".join(part.decode("utf-8", errors="ignore") if isinstance(part, bytes) else str(part) for part in getattr(rdata, "strings", []))
        if not joined:
            joined = rdata.to_text().strip('"')
        found_values.append(joined.strip())

    if expected_value in found_values:
        if redis_client:
            redis_client.set(cache_key, "1", ex=VERIFIED_TTL_SECONDS)
        return True, "dns_txt"

    return False, "token_mismatch"


def log_scan_authorisation(
    *,
    request_id: str,
    caller_ip: str,
    domain: str,
    tier: str,
    auth_method: str,
    outcome: str,
    reason: str,
    redis_client=None,
) -> None:
    record = {
        "event": "scan_authorisation",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "request_id": request_id,
        "caller_ip": caller_ip,
        "domain": domain,
        "tier": tier,
        "auth_method": auth_method,
        "outcome": outcome,
        "reason": reason,
    }
    line = json.dumps(record, separators=(",", ":"))
    print(line)
    if redis_client:
        try:
            entry_id = f"{int(time.time() * 1000)}-{hashlib.sha256(line.encode()).hexdigest()[:8]}"
            redis_client.lpush("adi:audit:scan_auth", json.dumps({"id": entry_id, **record}))
            redis_client.ltrim("adi:audit:scan_auth", 0, 999)
        except Exception:
            pass