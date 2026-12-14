PHISHING_PROBABILITY_THRESHOLD = 0.70


def classify_phishing_probability(probability):
    if not 0 <= probability <= 1:
        raise ValueError("Phishing probability must be between 0 and 1.")
    return (
        "phishing"
        if probability >= PHISHING_PROBABILITY_THRESHOLD
        else "legitimate"
    )
