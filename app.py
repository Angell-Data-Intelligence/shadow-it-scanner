import base64
import ipaddress
import os
import re
import subprocess
import time
import traceback
from urllib.parse import urlparse
import uuid

from auth import auth_bp, init_auth_schema, require_auth
from domain_auth import (
    is_demo_allowlisted,
    issue_dns_challenge,
    log_scan_authorisation,
    verify_dns_txt_ownership,
)
from flask import Flask, g, jsonify, request, send_file
import redis
import stripe

app = Flask(__name__)

app.register_blueprint(auth_bp)
try:
    init_auth_schema()
except Exception as exc:
    print(f"[!] Auth schema init warning: {exc}")

# =====================================================================
# REDIS CONNECTION POOL (TICKET #9 - BOUNDED BELOW 18 MAX CONNECTIONS)
# =====================================================================

REDIS_URL = os.getenv("REDIS_URL")
redis_pool = None
redis_client = None

if REDIS_URL:
    pool_kwargs = {
        "max_connections": 10,
        "socket_timeout": 5,
        "socket_connect_timeout": 5,
        "retry_on_timeout": True,
    }
    if REDIS_URL.startswith("rediss://"):
        pool_kwargs["ssl_cert_reqs"] = None
    redis_pool = redis.ConnectionPool.from_url(REDIS_URL, **pool_kwargs)
    redis_client = redis.Redis(connection_pool=redis_pool)


def _get_stripe_key() -> str | None:
    return os.getenv("STRIPE_SECRET_KEY") or stripe.api_key


def _to_plain_dict(obj) -> dict:
    if obj is None:
        return {}
    if isinstance(obj, dict):
        return obj
    if hasattr(obj, "to_dict"):
        return obj.to_dict()
    return dict(obj)


def _get_signature_verification_error():
    stripe_error_mod = getattr(stripe, "error", None)
    if stripe_error_mod is not None and hasattr(stripe_error_mod, "SignatureVerificationError"):
        return stripe_error_mod.SignatureVerificationError
    return getattr(stripe, "SignatureVerificationError", Exception)


# =====================================================================
# DOMAIN VALIDATION & RATE LIMIT HELPERS (TICKETS #15 & #16)
# =====================================================================

DOMAIN_LABEL_RE = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")
BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".arpa", ".onion")


def validate_target_domain(raw_domain: str) -> tuple[bool, str | None, str | None]:
    if not isinstance(raw_domain, str):
        return False, None, "Domain must be a string."

    candidate = raw_domain.strip().lower()
    if not candidate:
        return False, None, "Domain is required."

    if any(ch in candidate for ch in (" ", "\t", "\r", "\n", ";", "&", "|", "$", "`", "\\", '"', "'")):
        return False, None, "Domain contains invalid characters."

    if "://" in candidate:
        parsed = urlparse(candidate)
        host = parsed.hostname or ""
    else:
        host = candidate.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if ":" in host and host.count(":") == 1:
            host = host.split(":", 1)[0]

    host = host.strip(".")
    if not host or len(host) > 253 or "." not in host:
        return False, None, "Enter a valid root or subdomain (e.g., example.com)."

    if host == "localhost" or host.endswith(BLOCKED_SUFFIXES):
        return False, None, "Internal or local domains cannot be scanned."

    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_multicast
            or ip.is_unspecified
        ):
            return False, None, "IP addresses and private/internal ranges are not allowed."
        return False, None, "Direct IP scanning is not supported; provide a domain name."
    except ValueError:
        pass

    labels = host.split(".")
    if not all(DOMAIN_LABEL_RE.match(label) for label in labels):
        return False, None, "Domain contains invalid label formatting."

    tld = labels[-1]
    if not (tld.isalpha() and len(tld) >= 2) and not tld.startswith("xn--"):
        return False, None, "Domain must end with a valid TLD."

    return True, host, None


def get_client_ip(req) -> str:
    forwarded = req.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return req.remote_addr or "unknown"


def check_scan_rate_limit(
    redis_client,
    client_key: str,
    limit: int = 10,
    window_seconds: int = 60,
) -> tuple[bool, int]:
    if not redis_client:
        return True, 0

    window_bucket = int(time.time() // window_seconds)
    redis_key = f"adi:rl:scan:{client_key}:{window_bucket}"

    try:
        pipe = redis_client.pipeline()
        pipe.incr(redis_key)
        pipe.expire(redis_key, window_seconds + 5)
        count, _ = pipe.execute()

        if int(count) > limit:
            elapsed = int(time.time()) % window_seconds
            retry_after = max(1, window_seconds - elapsed)
            return False, retry_after
        return True, 0
    except Exception as exc:
        print(f"[!] Redis rate limit warning: {exc}")
        return True, 0


# =====================================================================
# HEALTH CHECK ROUTE
# =====================================================================

@app.route("/", methods=["GET"])
@app.route("/health", methods=["GET"])
def health_check():
    redis_ok = False
    if redis_client:
        try:
            redis_ok = bool(redis_client.ping())
        except Exception:
            redis_ok = False
    return jsonify({
        "status": "healthy",
        "service": "Angell Data Intelligence API",
        "redis_connected": redis_ok,
    }), 200


# =====================================================================
# DOMAIN VERIFICATION ROUTES (TICKET #42)
# =====================================================================

@app.route("/domain-verification/challenge", methods=["POST"])
def domain_verification_challenge():
    data = request.get_json(silent=True) or {}
    is_valid, domain, err = validate_target_domain(data.get("domain"))
    if not is_valid:
        return jsonify({"error": err}), 400
    return jsonify(issue_dns_challenge(redis_client, domain)), 200


@app.route("/domain-verification/verify", methods=["POST"])
def domain_verification_verify():
    data = request.get_json(silent=True) or {}
    is_valid, domain, err = validate_target_domain(data.get("domain"))
    if not is_valid:
        return jsonify({"error": err}), 400

    verified, reason = verify_dns_txt_ownership(redis_client, domain)
    status_code = 200 if verified else 400
    return jsonify({
        "domain": domain,
        "verified": verified,
        "reason": reason,
    }), status_code


# =====================================================================
# SCAN ROUTE (RATE LIMIT, VALIDATION, AUTH GATE & REDIS SLOT GUARD)
# =====================================================================

@app.route("/scan", methods=["POST"])
def scan():
    data = request.get_json(silent=True) or {}
    raw_domain = data.get("domain")
    tier = (data.get("tier") or "scout").strip().lower()

    is_valid, domain, err = validate_target_domain(raw_domain)
    if not is_valid:
        return jsonify({"error": err}), 400

    allowed, retry_after = check_scan_rate_limit(
        redis_client,
        get_client_ip(request),
        limit=10,
        window_seconds=60,
    )
    if not allowed:
        resp = jsonify({
            "error": "Rate limit exceeded. Please retry shortly.",
            "retry_after": retry_after,
        })
        resp.status_code = 429
        resp.headers["Retry-After"] = str(retry_after)
        return resp

    limits = {"scout": 20, "radar": 100, "sentinel": 500}
    limit = limits.get(tier, 20)

    request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
    caller_ip = get_client_ip(request)
    provided_api_key = request.headers.get("X-API-Key")

    if is_demo_allowlisted(domain, provided_api_key):
        auth_method = "demo_allowlist"
        authorized, reason = True, "allowlisted_with_api_key"
    else:
        authorized, reason = verify_dns_txt_ownership(redis_client, domain)
        auth_method = "dns_txt" if authorized else "denied"

    log_scan_authorisation(
        request_id=request_id,
        caller_ip=caller_ip,
        domain=domain,
        tier=tier,
        auth_method=auth_method,
        outcome="allowed" if authorized else "denied",
        reason=reason,
        redis_client=redis_client,
    )

    if not authorized:
        return jsonify({
            "error": "Domain ownership verification required.",
            "reason": reason,
            "challenge_endpoint": "/domain-verification/challenge",
        }), 403

    # Cap simultaneous recon subprocesses across workers using bounded Redis slot keys
    max_concurrent_scans = 2
    acquired_slot_key = None

    if redis_client:
        try:
            for slot_num in range(1, max_concurrent_scans + 1):
                candidate_key = f"adi:scan_slot:{slot_num}"
                if redis_client.set(candidate_key, "1", nx=True, ex=60):
                    acquired_slot_key = candidate_key
                    break

            if not acquired_slot_key:
                return jsonify({
                    "error": "Scanner capacity reached. Please retry in a few seconds."
                }), 429
        except Exception as e:
            print(f"[!] Redis scan guard warning: {e}")

    base_dir = os.path.dirname(os.path.abspath(__file__))
    env = os.environ.copy()
    env["TERM"] = "xterm-256color"

    cmd = [
        "python3",
        "core_engine/recon_pipeline.py",
        "--target", domain,
        "--limit", str(limit),
        "--tier", tier,
    ]

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=25)
    except subprocess.TimeoutExpired:
        return jsonify({"error": "Scan execution timed out on the server."}), 504
    finally:
        if redis_client and acquired_slot_key:
            try:
                redis_client.delete(acquired_slot_key)
            except Exception:
                pass

    pdf_filename = f"{domain}_executive_risk_report.pdf"
    pdf_path = os.path.join(base_dir, "core_engine", "data_outputs", pdf_filename)

    if os.path.exists(pdf_path):
        return send_file(
            pdf_path,
            mimetype="application/pdf",
            as_attachment=True,
            download_name=pdf_filename,
        )

    print(f"SUBPROCESS FAILED:\nSTDOUT: {result.stdout}\nSTDERR: {result.stderr}")
    return jsonify({
        "error": "Scan failed to generate PDF",
        "stdout": result.stdout,
        "debug": result.stderr,
    }), 500


# =====================================================================
# DOWNLOAD ROUTE
# =====================================================================

@app.route("/download", methods=["GET", "POST"])
def download():
    raw_domain = request.args.get("domain") or (request.get_json(silent=True) or {}).get("domain")
    is_valid, domain, err = validate_target_domain(raw_domain)
    if not is_valid:
        return jsonify({"error": err}), 400

    base_dir = os.path.dirname(os.path.abspath(__file__))
    outputs_dir = os.path.realpath(os.path.join(base_dir, "core_engine", "data_outputs"))

    if not os.path.exists(outputs_dir):
        return jsonify({"error": "Data outputs directory not found"}), 404

    matched_filename = f"{domain}_executive_risk_report.pdf"
    pdf_path = os.path.realpath(os.path.join(outputs_dir, matched_filename))

    if os.path.commonpath([outputs_dir, pdf_path]) != outputs_dir:
        return jsonify({"error": "Invalid report path"}), 400

    if os.path.exists(pdf_path):
        with open(pdf_path, "rb") as f:
            encoded_pdf = base64.b64encode(f.read()).decode("utf-8")

        return jsonify({
            "data": encoded_pdf,
            "contentType": "application/pdf",
            "filename": matched_filename,
        }), 200

    return jsonify({"error": f"Report PDF for {domain} not found. Please run a scan first."}), 404


# =====================================================================
# STRIPE CONFIGURATION & CHECKOUT SESSION ROUTE (TICKET #35)
# =====================================================================

PRICE_TO_TIER = {
    price_id: tier
    for tier, price_id in {
        "scout": os.getenv("STRIPE_PRICE_SCOUT"),
        "radar": os.getenv("STRIPE_PRICE_RADAR"),
        "sentinel": os.getenv("STRIPE_PRICE_SENTINEL"),
    }.items()
    if price_id
}


def _extract_tier_from_subscription(subscription) -> str | None:
    sub_dict = _to_plain_dict(subscription)
    items = ((sub_dict.get("items") or {}).get("data")) or []
    for item in items:
        item_dict = _to_plain_dict(item)
        price = _to_plain_dict(item_dict.get("price"))
        price_id = price.get("id")
        if price_id and price_id in PRICE_TO_TIER:
            return PRICE_TO_TIER[price_id]
    return None


@app.route("/create-checkout-session", methods=["POST"])
@require_auth
def create_checkout_session():
    stripe.api_key = _get_stripe_key()
    data = request.get_json(silent=True) or {}
    tier = (data.get("tier") or "scout").strip().lower()

    # Identity is strictly derived from the verified session, never request JSON.
    user_id = g.current_user["id"]
    customer_email = g.current_user["email"]
    stripe_customer_id = g.current_user.get("stripe_customer_id")

    price_mapping = {
        "scout": os.getenv("STRIPE_PRICE_SCOUT"),
        "radar": os.getenv("STRIPE_PRICE_RADAR"),
        "sentinel": os.getenv("STRIPE_PRICE_SENTINEL"),
    }

    price_id = price_mapping.get(tier)
    if not price_id:
        return jsonify({
            "error": f'Stripe Price ID for tier "{tier}" is not configured in Heroku environment variables.'
        }), 500

    session_params = {
        "line_items": [{"price": price_id, "quantity": 1}],
        "mode": "subscription",
        "client_reference_id": user_id,
        "metadata": {"user_id": user_id, "email": customer_email, "tier": tier},
        "success_url": "https://angelldataintelligence--shadow-scanner.retool.app/dashboard?session_id={CHECKOUT_SESSION_ID}",
        "cancel_url": "https://angelldataintelligence--shadow-scanner.retool.app/pricing",
    }
    if stripe_customer_id:
        session_params["customer"] = stripe_customer_id
    else:
        session_params["customer_email"] = customer_email

    try:
        checkout_session = stripe.checkout.Session.create(**session_params)
        return jsonify({"url": checkout_session.url}), 200
    except Exception as e:
        print("STRIPE CHECKOUT ERROR:", traceback.format_exc())
        return jsonify({"error": str(e)}), 500


# =====================================================================
# STRIPE WEBHOOK ROUTE
# =====================================================================

@app.route("/stripe-webhook", methods=["POST"])
def stripe_webhook():
    payload = request.get_data(as_text=False)
    sig_header = request.headers.get("Stripe-Signature")
    sig_error_cls = _get_signature_verification_error()

    live_webhook_secret = os.getenv("LIVE_STRIPE_WEBHOOK_SECRET")
    test_webhook_secret = os.getenv("TEST_STRIPE_WEBHOOK_SECRET")
    secrets = [s for s in [live_webhook_secret, test_webhook_secret] if s]

    event = None
    for secret in secrets:
        try:
            event = stripe.Webhook.construct_event(payload, sig_header, secret)
            break
        except sig_error_cls:
            continue
        except ValueError:
            return jsonify({"error": "Invalid payload"}), 400

    if not event:
        return jsonify({"error": "Invalid signature"}), 400

    event_dict = _to_plain_dict(event)
    event_type = event_dict.get("type")
    raw_obj = ((event_dict.get("data") or {}).get("object"))
    data_object = _to_plain_dict(raw_obj)

    if event_type == "checkout.session.completed":
        customer_details = _to_plain_dict(data_object.get("customer_details"))
        customer_email = data_object.get("customer_email") or customer_details.get("email")
        print(
            f" [+] Successful checkout for: {customer_email} "
            f"(customer: {data_object.get('customer')})"
        )

    elif event_type == "customer.subscription.updated":
        tier = _extract_tier_from_subscription(data_object)
        status = data_object.get("status")
        cancel_at_period_end = data_object.get("cancel_at_period_end")
        cancel_at = data_object.get("cancel_at")
        print(
            f" [+] Subscription updated: {data_object.get('id')} | "
            f"tier={tier} | status={status} | "
            f"cancel_at_period_end={cancel_at_period_end} | cancel_at={cancel_at}"
        )

    elif event_type == "customer.subscription.deleted":
        tier = _extract_tier_from_subscription(data_object)
        print(
            f" [+] Subscription deleted/cancelled: {data_object.get('id')} | "
            f"tier={tier}"
        )

    return jsonify({"status": "success"}), 200


# =====================================================================
# STRIPE BILLING PORTAL ROUTE (TICKET #35)
# =====================================================================

@app.route("/create-portal-session", methods=["POST"])
@require_auth
def create_portal_session():
    stripe.api_key = _get_stripe_key()

    # Identity and Stripe customer come strictly from the verified session.
    user_id = g.current_user["id"]
    email = g.current_user["email"]
    stripe_customer_id = g.current_user.get("stripe_customer_id")

    try:
        if stripe_customer_id:
            customer_id = stripe_customer_id
        else:
            customers = stripe.Customer.list(email=email, limit=1).data
            if customers:
                customer_id = customers[0].id
            else:
                return jsonify({
                    "error": "No Stripe billing customer found for this account.",
                    "user_id": user_id,
                }), 404

        portal_session = stripe.billing_portal.Session.create(
            customer=customer_id,
            return_url="https://angelldataintelligence--shadow-scanner.retool.app",
        )
        return jsonify({"url": portal_session.url}), 200

    except Exception as e:
        print("STRIPE PORTAL ERROR:", traceback.format_exc())
        return jsonify({"error": str(e)}), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))