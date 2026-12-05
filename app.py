import os
import subprocess
from flask import Flask, request, jsonify, send_file
import stripe
import base64
import traceback


app = Flask(__name__)

# =====================================================================
# HEALTH CHECK ROUTE
# =====================================================================

@app.route('/', methods=['GET'])
@app.route('/health', methods=['GET'])
def health_check():
    return jsonify({"status": "healthy", "service": "Angell Data Intelligence API"}), 200


# =====================================================================
# SCAN ROUTE
# =====================================================================

@app.route('/scan', methods=['POST'])
def scan():
    data = request.json or {}
    domain = data.get('domain')
    tier = data.get('tier', 'scout').strip().lower()

    if not domain:
        return jsonify({'error': 'Missing required parameter: domain'}), 400

    limits = {'scout': 20, 'radar': 100, 'sentinel': 500}
    limit = limits.get(tier, 20)

    base_dir = os.path.dirname(os.path.abspath(__file__))

    env = os.environ.copy()
    env["TERM"] = "xterm-256color"

    cmd = [
        "python3",
        "core_engine/recon_pipeline.py",
        "--target", str(domain),
        "--limit", str(limit),
        "--tier", str(tier)
    ]

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=25)
    except subprocess.TimeoutExpired:
        return jsonify({'error': 'Scan execution timed out on the server.'}), 504

    pdf_filename = f"{domain}_executive_risk_report.pdf"
    pdf_path = os.path.join(base_dir, "core_engine", "data_outputs", pdf_filename)

    if os.path.exists(pdf_path):
        return send_file(pdf_path, mimetype='application/pdf', as_attachment=True, download_name=pdf_filename)
    else:
        print(f"SUBPROCESS FAILED:\nSTDOUT: {result.stdout}\nSTDERR: {result.stderr}")
        return jsonify({
            'error': 'Scan failed to generate PDF',
            'stdout': result.stdout,
            'debug': result.stderr
        }), 500


# =====================================================================
# DOWNLOAD ROUTE
# =====================================================================

@app.route('/download', methods=['GET', 'POST'])
def download():
    domain = request.args.get('domain') or (request.json or {}).get('domain')

    if not domain:
        return jsonify({'error': 'Missing required parameter: domain'}), 400

    base_dir = os.path.dirname(os.path.abspath(__file__))
    outputs_dir = os.path.join(base_dir, "core_engine", "data_outputs")

    if not os.path.exists(outputs_dir):
        return jsonify({'error': 'Data outputs directory not found'}), 504

    matched_filename = f"{domain}_executive_risk_report.pdf"
    pdf_path = os.path.join(outputs_dir, matched_filename)

    if os.path.exists(pdf_path):
        with open(pdf_path, "rb") as f:
            encoded_pdf = base64.b64encode(f.read()).decode('utf-8')

        return jsonify({
            'data': encoded_pdf,
            'contentType': 'application/pdf',
            'filename': matched_filename
        }), 200
    else:
        return jsonify({'error': f'Report PDF for {domain} not found. Please run a scan first.'}), 404


# =====================================================================
# STRIPE CONFIGURATION & CHECKOUT SESSION ROUTE
# =====================================================================

stripe.api_key = os.getenv("STRIPE_SECRET_KEY")
live_webhook_secret = os.getenv("LIVE_STRIPE_WEBHOOK_SECRET")
test_webhook_secret = os.getenv("TEST_STRIPE_WEBHOOK_SECRET")

PRICE_TO_TIER = {
    price_id: tier
    for tier, price_id in {
        "scout": os.getenv("STRIPE_PRICE_SCOUT"),
        "radar": os.getenv("STRIPE_PRICE_RADAR"),
        "sentinel": os.getenv("STRIPE_PRICE_SENTINEL"),
    }.items()
    if price_id
}


def _extract_tier_from_subscription(subscription):
    sub_dict = subscription.to_dict() if hasattr(subscription, "to_dict") else dict(subscription)
    items = (sub_dict.get("items") or {}).get("data") or []
    price_ids = []
    for item in items:
        price = (item or {}).get("price") or {}
        if price.get("id"):
            price_ids.append(price["id"])
    # keep the rest of your tier-matching logic below using price_ids


@app.route('/create-checkout-session', methods=['POST'])
def create_checkout_session():
    data = request.json or {}
    tier = data.get('tier', 'scout').strip().lower()
    customer_email = data.get('email')

    price_mapping = {
        "scout": os.getenv("STRIPE_PRICE_SCOUT"),
        "radar": os.getenv("STRIPE_PRICE_RADAR"),
        "sentinel": os.getenv("STRIPE_PRICE_SENTINEL")
    }

    price_id = price_mapping.get(tier)
    if not price_id:
        return jsonify({'error': f'Stripe Price ID for tier "{tier}" is not configured in Heroku environment variables.'}), 500

    try:
        checkout_session = stripe.checkout.Session.create(
            customer_email=customer_email if customer_email else None,
            line_items=[{
                'price': price_id,
                'quantity': 1,
            }],
            mode='subscription',
            success_url='https://angelldataintelligence--shadow-scanner.retool.app/dashboard?session_id={CHECKOUT_SESSION_ID}',
            cancel_url='https://angelldataintelligence--shadow-scanner.retool.app/pricing',
        )
        return jsonify({'url': checkout_session.url}), 200
    except Exception as e:
        print("STRIPE CHECKOUT ERROR:", traceback.format_exc())
        return jsonify({'error': str(e)}), 500


# =====================================================================
# STRIPE WEBHOOK ROUTE
# =====================================================================

@app.route('/stripe-webhook', methods=['POST'])
def stripe_webhook():
    payload = request.get_data(as_text=False)
    sig_header = request.headers.get('Stripe-Signature')

    event = None
    secrets = [s for s in [live_webhook_secret, test_webhook_secret] if s]

    for secret in secrets:
        try:
            event = stripe.Webhook.construct_event(payload, sig_header, secret)
            break
        except stripe.error.SignatureVerificationError:
            continue
        except ValueError:
            return jsonify({"error": "Invalid payload"}), 400

    if not event:
        return jsonify({"error": "Invalid signature"}), 400

    event_type = event['type']
    data_object = event['data']['object']

    if event_type == 'checkout.session.completed':
        customer_email = data_object.get('customer_email') or data_object.get('customer_details', {}).get('email')
        print(f" [+] Successful checkout for: {customer_email} (customer: {data_object.get('customer')})")

    elif event_type == 'customer.subscription.updated':
        tier = _extract_tier_from_subscription(data_object)
        status = data_object.get('status')
        cancel_at_period_end = data_object.get('cancel_at_period_end')
        cancel_at = data_object.get('cancel_at')
        print(
            f" [+] Subscription updated: {data_object.get('id')} | "
            f"tier={tier} | status={status} | "
            f"cancel_at_period_end={cancel_at_period_end} | cancel_at={cancel_at}"
        )

    elif event_type == 'customer.subscription.deleted':
        tier = _extract_tier_from_subscription(data_object)
        print(f" [+] Subscription deleted/cancelled: {data_object.get('id')} | tier={tier}")

    return jsonify({"status": "success"}), 200


# =====================================================================
# STRIPE BILLING PORTAL ROUTE
# =====================================================================

@app.route('/create-portal-session', methods=['POST'])
def create_portal_session():
    expected_key = os.getenv("INTERNAL_API_KEY")
    if expected_key:
        provided_key = request.headers.get("X-API-Key")
        if provided_key != expected_key:
            return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json() or {}
    email = (data.get('email') or '').strip()

    if not email:
        return jsonify({"error": "Email is required"}), 400

    try:
        customers = stripe.Customer.list(email=email, limit=1).data
        if customers:
            customer_id = customers[0].id
        else:
            new_customer = stripe.Customer.create(email=email)
            customer_id = new_customer.id

        portal_session = stripe.billing_portal.Session.create(
            customer=customer_id,
            return_url="https://angelldataintelligence--shadow-scanner.retool.app",
        )
        return jsonify({"url": portal_session.url}), 200

    except Exception as e:
        print("STRIPE PORTAL ERROR:", traceback.format_exc())
        return jsonify({"error": str(e)}), 500


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 5000)))