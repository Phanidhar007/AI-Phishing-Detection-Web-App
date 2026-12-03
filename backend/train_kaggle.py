import os
import random

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split

# Well-known legitimate domains. The Kaggle corpus is old and mostly contains
# legacy sites, so without these the model learns "short bare domain" as a
# phishing pattern and flags google.com / paypal.com. Generating modern
# legitimate variants keeps those safe without weakening phishing detection.
POPULAR_DOMAINS = [
    "google.com", "youtube.com", "facebook.com", "wikipedia.org", "yahoo.com",
    "amazon.com", "twitter.com", "instagram.com", "linkedin.com", "netflix.com",
    "microsoft.com", "apple.com", "github.com", "reddit.com", "stackoverflow.com",
    "medium.com", "pinterest.com", "tumblr.com", "twitch.tv", "discord.com",
    "spotify.com", "zoom.us", "dropbox.com", "cloudflare.com", "slack.com",
    "notion.so", "figma.com", "canva.com", "trello.com", "evernote.com",
    "nytimes.com", "cnn.com", "bbc.com", "theguardian.com", "forbes.com",
    "imdb.com", "quora.com", "walmart.com", "ebay.com", "target.com",
    "paypal.com", "stripe.com", "salesforce.com", "hubspot.com", "mailchimp.com",
    "whatsapp.com", "telegram.org", "tiktok.com", "snapchat.com", "adobe.com",
    "oracle.com", "ibm.com", "intel.com", "nvidia.com", "samsung.com", "sony.com",
    "booking.com", "airbnb.com", "uber.com", "lyft.com", "doordash.com",
    "instacart.com", "chase.com", "bankofamerica.com", "wellsfargo.com", "citi.com",
    "capitalone.com", "americanexpress.com", "visa.com", "mastercard.com",
    "coinbase.com", "binance.com", "flipkart.com", "myntra.com", "swiggy.com",
    "zomato.com", "paytm.com", "phonepe.com", "irctc.co.in", "india.gov.in",
    "gov.in", "nic.in", "openai.com", "anthropic.com",
]

SUBDOMAINS = ["", "www.", "mail.", "m.", "en.", "support.", "docs.", "news.", "shop."]
PATHS = [
    "", "/", "/login", "/home", "/about", "/contact", "/search", "/profile",
    "/settings", "/dashboard", "/pricing", "/docs", "/help", "/faq", "/terms",
    "/privacy", "/articles/2026/technology", "/products?ref=nav", "/user/account",
]


def generate_legitimate_urls(count):
    random.seed(42)
    urls = []
    for _ in range(count):
        proto = random.choice(["https://", "http://", ""])
        sub = random.choice(SUBDOMAINS)
        domain = random.choice(POPULAR_DOMAINS)
        path = random.choice(PATHS)
        urls.append(f"{proto}{sub}{domain}{path}")
    return urls


def train_kaggle_model():
    data_path = os.path.join("data", "phishing_site_urls.csv")
    if not os.path.exists(data_path):
        # Fallback if renamed
        data_path = os.path.join("data", "all_urls.csv")
        if not os.path.exists(data_path):
            print("Error: Kaggle CSV file 'phishing_site_urls.csv' not found in backend/data/.")
            print("Please place the extracted CSV in backend/data/ and rename it to 'phishing_site_urls.csv'.")
            return

    print(f"Loading Kaggle Phishing Dataset from {data_path}...")
    df = pd.read_csv(data_path)
    df.columns = [col.lower().strip() for col in df.columns]
    print(f"Dataset shape: {df.shape}")

    if "url" not in df.columns or "label" not in df.columns:
        print("Error: CSV must contain 'url' and 'label' columns.")
        print(f"Found columns: {list(df.columns)}")
        return

    df["url"] = df["url"].astype(str).str.strip()
    df = df[df["url"].str.len() > 0]

    print("Unique labels in Kaggle dataset:")
    print(df["label"].value_counts())

    # Map labels: 'bad' -> 1 (phishing), others (good) -> 0
    df["target"] = df["label"].apply(lambda x: 1 if str(x).lower().strip() == "bad" else 0)

    print("\nExtracting balanced sample of 50,000 URLs for training...")
    bad_df = df[df["target"] == 1]
    good_df = df[df["target"] == 0]

    sample_size = min(25000, len(bad_df), len(good_df))

    bad_sample = bad_df.sample(n=sample_size, random_state=42)
    good_sample = good_df.sample(n=sample_size, random_state=42)

    # Add ~10% synthetic modern legitimate URLs so common safe sites are not
    # misclassified as phishing (the Kaggle good set predates most of them).
    synthetic_count = max(1, sample_size // 10)
    synthetic_df = pd.DataFrame(
        {
            "url": generate_legitimate_urls(synthetic_count),
            "label": "good",
            "target": 0,
        }
    )

    balanced_df = pd.concat([bad_sample, good_sample, synthetic_df], ignore_index=True)
    balanced_df = balanced_df.sample(frac=1, random_state=42).reset_index(drop=True)
    print(f"Balanced training subset size: {len(balanced_df)} URLs "
          f"({sample_size} bad, {sample_size} good, {synthetic_count} synthetic good).")

    X = balanced_df["url"]
    y = balanced_df["target"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    print("\nVectorizing URLs using TF-IDF (char n-grams 3-5)...")
    vectorizer = TfidfVectorizer(analyzer="char", ngram_range=(3, 5), min_df=3)
    X_train_vec = vectorizer.fit_transform(X_train)
    X_test_vec = vectorizer.transform(X_test)

    print(f"Vocabulary size: {len(vectorizer.vocabulary_)}")

    print("\nTraining Random Forest Classifier on Kaggle data...")
    model = RandomForestClassifier(n_estimators=100, max_depth=35, random_state=42, n_jobs=-1)
    model.fit(X_train_vec, y_train)

    # Evaluate
    y_pred = model.predict(X_test_vec)
    accuracy = accuracy_score(y_test, y_pred)
    print(f"\nTest Set Accuracy: {accuracy:.4f}")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=["Good", "Bad"]))

    # Sanity check on canonical URLs the training split may not contain.
    safe_examples = [
        "https://www.google.com",
        "https://www.paypal.com",
        "https://www.amazon.com",
        "https://github.com",
        "https://www.flipkart.com",
        "https://www.irctc.co.in",
        "https://www.microsoft.com",
        "https://www.wikipedia.org",
    ]
    phishing_examples = [
        "http://paypal.com.secure-login.verify-account.tk/login",
        "http://appleid.apple.com-verify.support/login",
        "http://amaz0n-security-update.com/account",
        "http://login.microsoftonline.com.secure-auth.xyz/",
    ]
    safe_proba = model.predict_proba(vectorizer.transform(safe_examples))[:, 1]
    phish_proba = model.predict_proba(vectorizer.transform(phishing_examples))[:, 1]
    print("Sanity check — safe URLs (should be low):")
    for url, prob in zip(safe_examples, safe_proba):
        print(f"  {prob:.3f}  {url}")
    print("Sanity check — phishing URLs (should be high):")
    for url, prob in zip(phishing_examples, phish_proba):
        print(f"  {prob:.3f}  {url}")

    # Save
    models_dir = "models"
    data_dir = "data"
    os.makedirs(models_dir, exist_ok=True)
    os.makedirs(data_dir, exist_ok=True)

    model_path = os.path.join(models_dir, "phish_model.pkl")
    vectorizer_path = os.path.join(data_dir, "vectorizer.pkl")

    print(f"\nSaving model to {model_path}...")
    joblib.dump(model, model_path)

    print(f"Saving vectorizer to {vectorizer_path}...")
    joblib.dump(vectorizer, vectorizer_path)

    print("\nKaggle model training completed successfully!")


if __name__ == "__main__":
    train_kaggle_model()
