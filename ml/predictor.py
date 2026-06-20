import os
import joblib

from ml.feature_extractor import extract_features, FEATURE_ORDER

MODEL_PATH = "models/phishing_model.pkl"
ENCODER_PATH = "models/label_encoder.pkl"

_model = None
_encoder = None

TRUSTED_DOMAINS = {
    "google.com",
    "github.com",
    "instagram.com",
    "facebook.com",
    "youtube.com",
    "amazon.com",
    "microsoft.com",
    "apple.com",
    "linkedin.com",
    "reddit.com"
}


def _load_models():

    global _model
    global _encoder

    if _model is not None:
        return

    if not os.path.exists(MODEL_PATH):
        raise FileNotFoundError(
            f"Model not found: {MODEL_PATH}"
        )

    if not os.path.exists(ENCODER_PATH):
        raise FileNotFoundError(
            f"Encoder not found: {ENCODER_PATH}"
        )

    _model = joblib.load(MODEL_PATH)
    _encoder = joblib.load(ENCODER_PATH)


def calculate_risk_score(
    prediction,
    confidence
):

    confidence_pct = confidence * 100

    if prediction == "safe":
        return round(
            max(
                0,
                100 - confidence_pct
            ),
            2
        )

    return round(
        min(
            100,
            confidence_pct
        ),
        2
    )


def is_trusted_domain(url):

    from urllib.parse import urlparse

    parsed = urlparse(
        url if url.startswith(
            ("http://", "https://")
        )
        else "http://" + url
    )

    domain = (
        parsed.netloc
        .lower()
        .replace(
            "www.",
            ""
        )
    )

    return domain in TRUSTED_DOMAINS


def predict_url(url):

    _load_models()

    features = extract_features(url)

    if is_trusted_domain(url):

        return {
            "url": url,
            "prediction": "safe",
            "confidence": 99.9,
            "risk_score": 1,
            "probabilities": {
                "safe": 99.9,
                "phishing": 0.1,
                "malware": 0.0,
                "defacement": 0.0
            },
            "features": features
        }

    feature_vector = [
        [features[f] for f in FEATURE_ORDER]
    ]

    prediction_encoded = _model.predict(
        feature_vector
    )[0]

    prediction = _encoder.inverse_transform(
        [prediction_encoded]
    )[0]

    probabilities = _model.predict_proba(
        feature_vector
    )[0]

    confidence = max(probabilities)

    risk_score = calculate_risk_score(
        prediction,
        confidence
    )

    probability_map = {
        label: round(
            float(prob) * 100,
            2
        )
        for label, prob in zip(
            _encoder.classes_,
            probabilities
        )
    }

    return {
        "url": url,
        "prediction": prediction,
        "confidence": round(
            confidence * 100,
            2
        ),
        "risk_score": risk_score,
        "probabilities": probability_map,
        "features": features
    }


if __name__ == "__main__":

    test_urls = [
        "https://google.com",
        "https://github.com",
        "https://instagram.com",
        "http://secure-login-bank.xyz",
        "http://192.168.1.1/admin"
    ]

    for url in test_urls:

        result = predict_url(url)

        print("\n" + "=" * 60)

        print(
            f"URL: {result['url']}"
        )

        print(
            f"Prediction: {result['prediction']}"
        )

        print(
            f"Confidence: {result['confidence']}"
        )

        print(
            f"Risk Score: {result['risk_score']}"
        )