import os
import json
import time
import logging
from datetime import datetime
from flask import Flask, request, jsonify, render_template
from ml.predictor import predict_url
from ml.explanation_engine import explain


# ---------------------------------------------------------------------------
# App Setup
# ---------------------------------------------------------------------------

app = Flask(__name__)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)s  %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Model Metadata (loaded once at startup)
# ---------------------------------------------------------------------------

METADATA_PATH = "models/model_metadata.json"
_model_metadata = {}

def load_metadata():
    global _model_metadata
    if os.path.exists(METADATA_PATH):
        with open(METADATA_PATH, "r") as f:
            _model_metadata = json.load(f)
        logger.info(f"Model metadata loaded — accuracy: {_model_metadata.get('accuracy')}%")
    else:
        logger.warning("model_metadata.json not found. Run train_model.py first.")


# ---------------------------------------------------------------------------
# Rate Limiting (simple in-memory, per IP)
# ---------------------------------------------------------------------------

_rate_limit_store = {}

RATE_LIMIT     = 30      # Max requests
RATE_WINDOW    = 60      # Per 60 seconds


def is_rate_limited(ip):
    now = time.time()
    window_start = now - RATE_WINDOW

    if ip not in _rate_limit_store:
        _rate_limit_store[ip] = []

    # Clear old timestamps outside the window
    _rate_limit_store[ip] = [
        t for t in _rate_limit_store[ip] if t > window_start
    ]

    if len(_rate_limit_store[ip]) >= RATE_LIMIT:
        return True

    _rate_limit_store[ip].append(now)
    return False


# ---------------------------------------------------------------------------
# Input Validation
# ---------------------------------------------------------------------------

def validate_url_input(data):
    """
    Validates the incoming JSON body.
    Returns (url, error_message).
    error_message is None if valid.
    """
    if not data:
        return None, "Request body is empty or not valid JSON."

    url = data.get("url", "").strip()

    if not url:
        return None, "Field 'url' is required and cannot be empty."

    if len(url) > 2048:
        return None, "URL exceeds maximum allowed length of 2048 characters."

    return url, None


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    """Serve the main frontend page."""
    return render_template("index.html")


@app.route("/api/analyze", methods=["POST"])
def analyze():
    """
    POST /api/analyze
    Body : { "url": "https://example.com" }

    Response:
    {
        "success": true,
        "url": "...",
        "prediction": "phishing",
        "confidence": 94.5,
        "risk_score": 94.5,
        "risk_level": "critical",
        "probabilities": { "safe": 3.2, "phishing": 94.5, ... },
        "explanation": {
            "summary": "...",
            "high_count": 3,
            "medium_count": 2,
            "low_count": 8,
            "factors": [...]
        },
        "features": { ... },
        "analyzed_at": "2024-01-15T10:30:00"
    }
    """

    # --- Rate limit check ---
    client_ip = request.headers.get("X-Forwarded-For", request.remote_addr)
    if is_rate_limited(client_ip):
        logger.warning(f"Rate limit hit — IP: {client_ip}")
        return jsonify({
            "success": False,
            "error":   "Too many requests. Please wait before trying again.",
            "code":    "RATE_LIMITED"
        }), 429

    # --- Parse + validate input ---
    data = request.get_json(silent=True)
    url, validation_error = validate_url_input(data)

    if validation_error:
        return jsonify({
            "success": False,
            "error":   validation_error,
            "code":    "INVALID_INPUT"
        }), 400

    # --- Run prediction pipeline ---
    start = time.time()

    try:
        result = predict_url(url)
    except FileNotFoundError as e:
        logger.error(f"Model not found: {e}")
        return jsonify({
            "success": False,
            "error":   "ML model is not loaded. Please contact the administrator.",
            "code":    "MODEL_NOT_FOUND"
        }), 503
    except ValueError as e:
        logger.warning(f"Invalid URL submitted: {url} — {e}")
        return jsonify({
            "success": False,
            "error":   f"Invalid URL format: {str(e)}",
            "code":    "INVALID_URL"
        }), 400
    except Exception as e:
        logger.error(f"Prediction failed for URL '{url}': {e}", exc_info=True)
        return jsonify({
            "success": False,
            "error":   "An unexpected error occurred during analysis.",
            "code":    "PREDICTION_ERROR"
        }), 500

    elapsed_ms = round((time.time() - start) * 1000, 2)

    # --- Generate explanation ---
    try:
        explanation = explain(result["prediction"], result["features"])
    except Exception as e:
        logger.warning(f"Explanation generation failed: {e}")
        explanation = {
            "summary":      "Explanation unavailable.",
            "high_count":   0,
            "medium_count": 0,
            "low_count":    0,
            "factors":      []
        }

    # --- Map risk score to a human-readable level ---
    risk_score = result["risk_score"]

    if risk_score >= 80:
        risk_level = "critical"
    elif risk_score >= 60:
        risk_level = "high"
    elif risk_score >= 35:
        risk_level = "medium"
    elif risk_score >= 10:
        risk_level = "low"
    else:
        risk_level = "safe"

    # --- Log the result ---
    logger.info(
        f"[ANALYZED] {result['prediction'].upper():12} | "
        f"risk={risk_score:>5.1f} | "
        f"conf={result['confidence']:>5.1f}% | "
        f"{elapsed_ms}ms | "
        f"{url[:80]}"
    )

    # --- Build response ---
    return jsonify({
        "success":      True,
        "url":          result["url"],
        "prediction":   result["prediction"],
        "confidence":   result["confidence"],
        "risk_score":   risk_score,
        "risk_level":   risk_level,
        "probabilities": result["probabilities"],
        "explanation":  explanation,
        "features":     result["features"],
        "elapsed_ms":   elapsed_ms,
        "analyzed_at":  datetime.now().isoformat(),
    }), 200


@app.route("/api/health", methods=["GET"])
def health():
    """
    GET /api/health
    Returns server and model status.
    Used by frontend to check if the backend is ready.
    """
    model_ready = os.path.exists("models/phishing_model.pkl")

    return jsonify({
        "status":      "ok" if model_ready else "degraded",
        "model_ready": model_ready,
        "model_info": {
            "accuracy":      _model_metadata.get("accuracy"),
            "trained_at":    _model_metadata.get("trained_at"),
            "total_samples": _model_metadata.get("total_samples"),
            "classes":       _model_metadata.get("classes"),
            "feature_count": _model_metadata.get("feature_count"),
        },
        "server_time": datetime.now().isoformat(),
        "version":     "1.0.0",
    }), 200


@app.route("/api/features", methods=["GET"])
def features_info():
    """
    GET /api/features
    Returns the list of features used by the model.
    Useful for the frontend's feature breakdown panel.
    """
    from ml.feature_extractor import FEATURE_ORDER

    FEATURE_LABELS = {
        "url_length":               "URL Length",
        "domain_length":            "Domain Length",
        "path_length":              "Path Length",
        "query_length":             "Query String Length",
        "dot_count":                "Dot Count",
        "hyphen_count":             "Hyphen Count",
        "underscore_count":         "Underscore Count",
        "slash_count":              "Slash Count",
        "question_mark_count":      "Question Mark Count",
        "equal_count":              "Equal Sign Count",
        "ampersand_count":          "Ampersand Count",
        "at_count":                 "At Symbol Count",
        "digit_count":              "Digit Count",
        "subdomain_count":          "Subdomain Depth",
        "https":                    "HTTPS",
        "contains_ip":              "Contains IP Address",
        "has_at_symbol":            "Has @ Symbol",
        "suspicious_keyword_count": "Suspicious Keywords",
        "suspicious_tld":           "Suspicious TLD",
        "entropy":                  "URL Entropy",
    }

    return jsonify({
        "features": [
            {"key": f, "label": FEATURE_LABELS.get(f, f)}
            for f in FEATURE_ORDER
        ]
    }), 200


# ---------------------------------------------------------------------------
# Error Handlers
# ---------------------------------------------------------------------------

@app.errorhandler(404)
def not_found(e):
    return jsonify({
        "success": False,
        "error":   "Endpoint not found.",
        "code":    "NOT_FOUND"
    }), 404


@app.errorhandler(405)
def method_not_allowed(e):
    return jsonify({
        "success": False,
        "error":   "Method not allowed.",
        "code":    "METHOD_NOT_ALLOWED"
    }), 405


@app.errorhandler(500)
def internal_error(e):
    return jsonify({
        "success": False,
        "error":   "Internal server error.",
        "code":    "INTERNAL_ERROR"
    }), 500


# ---------------------------------------------------------------------------
# Startup
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    load_metadata()

    logger.info("="*50)
    logger.info("  PhishGuard AI — Starting Server")
    logger.info("  http://127.0.0.1:5000")
    logger.info("="*50)

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=False,
    )