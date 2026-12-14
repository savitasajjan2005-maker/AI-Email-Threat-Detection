from pathlib import Path

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
    recall_score,
)
from sklearn.model_selection import (
    StratifiedKFold,
    cross_validate,
    train_test_split,
)
from sklearn.pipeline import Pipeline

from classification import PHISHING_PROBABILITY_THRESHOLD, classify_phishing_probability

ROOT = Path(__file__).resolve().parent
DATA_DIR = ROOT / "data"
PUBLIC_DATA = DATA_DIR / "phishing_email_public.csv"
KAGGLE_DATA = DATA_DIR / "kaggle" / "Phishing_Email.csv"
DEMO_DATA = DATA_DIR / "emails.csv"
MAX_EMAIL_CHARS = 100_000


def predict_with_threshold(estimator, texts):
    classes = [str(label).lower() for label in estimator.classes_]
    phishing_index = classes.index("phishing")
    probabilities = estimator.predict_proba(texts)[:, phishing_index]
    return [
        classify_phishing_probability(float(probability))
        for probability in probabilities
    ]


def thresholded_accuracy(estimator, texts, labels):
    return accuracy_score(labels, predict_with_threshold(estimator, texts))


def thresholded_balanced_accuracy(estimator, texts, labels):
    return balanced_accuracy_score(labels, predict_with_threshold(estimator, texts))


def thresholded_phishing_recall(estimator, texts, labels):
    predictions = predict_with_threshold(estimator, texts)
    return recall_score(labels, predictions, pos_label="phishing")


def load_training_data():
    if KAGGLE_DATA.exists():
        kaggle_source = KAGGLE_DATA
        raw_df = pd.read_csv(
            kaggle_source,
            usecols=["Email Text", "Email Type"],
        )
        df = raw_df.rename(
            columns={"Email Text": "text", "Email Type": "source_label"}
        )
        df["label"] = df["source_label"].map(
            {"Safe Email": "legitimate", "Phishing Email": "phishing"}
        )
        source = f"{KAGGLE_DATA.parent.name}/{KAGGLE_DATA.name}"
    elif PUBLIC_DATA.exists():
        raw_df = pd.read_csv(
            PUBLIC_DATA,
            usecols=["Email Text", "Email Type"],
        )
        df = raw_df.rename(
            columns={"Email Text": "text", "Email Type": "source_label"}
        )
        df["label"] = df["source_label"].map(
            {"Safe Email": "legitimate", "Phishing Email": "phishing"}
        )
        source = PUBLIC_DATA.name
    elif DEMO_DATA.exists():
        df = pd.read_csv(DEMO_DATA)
        source = DEMO_DATA.name
    else:
        raise FileNotFoundError(
            f"No training data found at {PUBLIC_DATA} or {DEMO_DATA}."
        )

    if df["label"].isna().any():
        raise ValueError("Training data contains missing or unrecognized labels.")

    original_rows = len(df)
    df["text"] = df["text"].astype("string").str.strip()
    valid_text = (
        df["text"].notna()
        & df["text"].ne("")
        & df["text"].str.len().le(MAX_EMAIL_CHARS)
    )
    df = df.loc[valid_text].copy()
    df["normalized_text"] = df["text"].str.casefold()

    conflicting_labels = df.groupby("normalized_text")["label"].transform("nunique")
    conflicting_rows = int(conflicting_labels.gt(1).sum())
    df = df.loc[conflicting_labels.eq(1)].drop_duplicates(
        subset="normalized_text"
    )
    df = df[["text", "label"]]

    class_counts = df["label"].value_counts()
    if len(class_counts) != 2 or class_counts.min() < 5:
        raise ValueError(
            "Training data must contain at least five examples of both "
            "'phishing' and 'legitimate'."
        )

    print(f"Training source: {source}")
    print(
        f"Rows: {original_rows} -> {len(df)} after removing invalid, "
        f"oversized, duplicate, and conflicting examples "
        f"({conflicting_rows} conflicting rows)."
    )
    print(f"Class counts: {class_counts.to_dict()}")
    return df


df = load_training_data()
X_train, X_test, y_train, y_test = train_test_split(
    df["text"],
    df["label"],
    test_size=0.2,
    random_state=42,
    stratify=df["label"],
)

model = Pipeline(
    [
        (
            "tfidf",
            TfidfVectorizer(
                ngram_range=(1, 2),
                lowercase=True,
                stop_words="english",
            ),
        ),
        (
            "classifier",
            LogisticRegression(max_iter=1000, class_weight="balanced"),
        ),
    ]
)

model.fit(X_train, y_train)
pred = predict_with_threshold(model, X_test)
print(
    "Phishing probability threshold: "
    f"{PHISHING_PROBABILITY_THRESHOLD:.0%}"
)
print(f"Holdout accuracy: {accuracy_score(y_test, pred):.1%}")
print(f"Holdout balanced accuracy: {balanced_accuracy_score(y_test, pred):.1%}")
print(
    classification_report(
        y_test,
        pred,
        labels=["legitimate", "phishing"],
        zero_division=0,
    )
)

cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
scoring = {
    "accuracy": thresholded_accuracy,
    "balanced_accuracy": thresholded_balanced_accuracy,
    "phishing_recall": thresholded_phishing_recall,
}
cv_results = cross_validate(model, df["text"], df["label"], cv=cv, scoring=scoring)
for metric in scoring:
    scores = cv_results[f"test_{metric}"]
    print(f"5-fold {metric}: {scores.mean():.1%} +/- {scores.std():.1%}")

model.fit(df["text"], df["label"])
model_dir = ROOT / "models"
model_dir.mkdir(exist_ok=True)
joblib.dump(model, model_dir / "email_detector.joblib")
print("Model saved in models/email_detector.joblib")
