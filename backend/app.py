import os
from pathlib import Path

import joblib
from flask import Flask, jsonify, request
from flask_cors import CORS

# Resolve paths relative to this file so the server works from any working
# directory (backend/, the repo root, Render, Docker, ...).
BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "models" / "phish_model.pkl"
VECTORIZER_PATH = BASE_DIR / "data" / "vectorizer.pkl"

app = Flask(__name__)
CORS(app)


def _load_artifact(path: Path, label: str):
    if not path.exists():
        raise FileNotFoundError(
            f"{label} not found at {path}. "
            "Run `python train.py` (or `python train_kaggle.py`) from the backend directory first."
        )
    return joblib.load(path)


model = _load_artifact(MODEL_PATH, "Model")
vectorizer = _load_artifact(VECTORIZER_PATH, "Vectorizer")


def _phishing_probability(features) -> float:
    """Return P(phishing) regardless of the class ordering stored in the model."""
    probabilities = model.predict_proba(features)[0]
    classes = list(model.classes_)
    if 1 in classes:
        return float(probabilities[classes.index(1)])
    # Fallback: binary classifier with a single class.
    return float(probabilities[-1])


@app.get("/")
def index():
    return jsonify(
        {
            "service": "AI Shield phishing detection backend",
            "status": "ok",
            "endpoints": ["/health", "/predict"],
        }
    )


@app.get("/health")
def health():
    return jsonify(
        {
            "status": "ok",
            "model_loaded": model is not None,
            "vectorizer_loaded": vectorizer is not None,
        }
    )


@app.route("/predict", methods=["POST"])
def predict():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400

    url = data.get("url")

    if not isinstance(url, str) or not url.strip():
        return jsonify({"error": "Missing URL"}), 400

    url = url.strip()

    try:
        features = vectorizer.transform([url])
        prediction = int(model.predict(features)[0])
        probability = _phishing_probability(features)
    except Exception as exc:  # pragma: no cover - defensive
        return jsonify({"error": f"Prediction failed: {exc}"}), 500

    return jsonify(
        {
            "prediction": prediction,
            "probability": probability,
            "is_phishing": bool(prediction == 1),
        }
    )


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    debug = os.environ.get("FLASK_DEBUG", "").lower() in {"1", "true", "yes"}
    print(f"Loading model from {MODEL_PATH}")
    print(f"Loading vectorizer from {VECTORIZER_PATH}")
    print(f"AI Shield backend listening on http://0.0.0.0:{port}")
    app.run(host="0.0.0.0", port=port, debug=debug)
