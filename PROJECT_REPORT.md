# 1. Intelligent Phishing Email Detection and Prevention System

## 1. Project Overview

**Project name:** 1. Intelligent Phishing Email Detection and Prevention System

**Purpose:** Provide an educational email-analysis application that combines machine-learning classification with rule-based indicators to estimate whether an email is phishing or legitimate.

**Technology stack:**

| Component | Technology |
|---|---|
| User interface | Streamlit |
| Programming language | Python |
| Text processing | scikit-learn TF-IDF |
| Classification | Logistic Regression |
| Local chat generation | Ollama with Qwen 2.5 3B by default |
| Data processing | Pandas |
| Visualization | Streamlit charts |
| Authentication and history | SQLite |
| Model serialization | Joblib |

**Repository entry points:**

- [app.py](app.py) - Streamlit interface, authentication, detection, and dashboard
- [app_pages/security_assistant.py](app_pages/security_assistant.py) - Local AI chat page
- [local_ai.py](local_ai.py) - Ollama status and local chat API integration
- [train_model.py](train_model.py) - Training pipeline and model generation
- [history.py](history.py) - SQLite scan-history operations
- [data/emails.csv](data/emails.csv) - Small demo dataset and fallback
- `data/kaggle/Phishing_Email.csv` - Kaggle training corpus; downloaded separately and ignored by Git
- `data/phishing_email_public.csv` - Optional fallback public training corpus
- [models/email_detector.joblib](models/email_detector.joblib) - Serialized trained model
- [users.db](users.db) - Local authentication and scan-history database

## 2. System Goals

The project aims to:

1. Support account registration and login with salted password hashing.
2. Analyse pasted email subject and body text.
3. Estimate whether an email is phishing or legitimate.
4. Identify suspicious words and URL patterns.
5. Identify email-language patterns associated with urgency, threats, emotional manipulation, impersonation, and requests for sensitive information.
6. Present an interpretable threat score and context-specific security recommendations.
7. Answer questions about the latest scan through a local security assistant.
8. Store scan history and security analytics.

This is a prototype and is not a substitute for an enterprise email-security gateway or human security review.

## 3. Dataset

The trainer prefers `data/kaggle/Phishing_Email.csv` when present, then falls back to `data/phishing_email_public.csv`, and finally to the 50-row demo dataset in `data/emails.csv`.

The primary corpus is the [Phishing Email Detection dataset](https://www.kaggle.com/datasets/subhajournal/phishingemails), downloaded directly from Kaggle under LGPL-3.0. Its source split contains 18,650 rows:

- 11,322 Safe Email
- 7,328 Phishing Email

The trainer removes missing, blank, and over-100,000-character messages; removes normalized exact-duplicate text; and removes all rows for identical text with conflicting labels. In the current training run, 17,515 rows remained:

- 10,973 legitimate
- 6,542 phishing

The corpus is historical and its phishing class may include ordinary spam. It is useful for a larger prototype benchmark, but does not by itself establish accuracy on current inboxes. The raw corpus is kept outside Git because it contains email content; review its license before redistribution.

**Dataset limitations:**

- The public corpus is historical and may not represent modern phishing campaigns.
- Its phishing label may include ordinary spam.
- A random split of one corpus can retain source-specific patterns and near-duplicates across folds.
- When the public corpus is unavailable, the 50-row demo fallback is too small for meaningful performance estimates.
- Neither dataset is an independent, current-inbox test set.

## 4. System Architecture

```text
User
  |
  v
Streamlit authentication page
  |
  +--> SQLite users table
  |
  v
Authenticated app with top navigation
  |
  +--> Analyze email
  |      +--> TF-IDF and Logistic Regression
  |      +--> Keyword, behavior-language, and URL-pattern checks
  |      +--> Context-specific security recommendations
  |      +--> Combined threat score
  |      +--> Account-scoped SQLite scan_history
  |
  +--> Security assistant
  |      +--> Ollama local LLM generates answers from the latest scan evidence
  |      +--> Built-in deterministic fallback when Ollama is unavailable
  |
  +--> Security dashboard
         +--> Account-scoped scan history
         +--> Filters, charts, and CSV export
```

## 5. Authentication Design

The application supports registration, login, logout, and CAPTCHA verification.

### Registration

1. Validate the email format.
2. Require a password of at least eight characters.
3. Require password confirmation.
4. Verify the mathematical CAPTCHA.
5. Generate a random 16-byte salt.
6. Hash the password using PBKDF2-HMAC-SHA256.
7. Store the email, salt, and hash in SQLite.

The password is not stored in plaintext.

### Login

1. Normalize and look up the email address.
2. Retrieve the account's stored salt and hash.
3. Recalculate the password hash.
4. Compare hashes using constant-time `hmac.compare_digest`.
5. Store authentication and email identity in Streamlit session state.

### Database tables

The `users` table contains:

- `id`
- `email`
- `salt`
- `password_hash`

The `scan_history` table contains:

- `id`
- `email`
- `prediction`
- `threat_score`
- `scan_date`

## 6. Machine-Learning Pipeline

The training script creates a scikit-learn pipeline:

```text
Email text
  -> TF-IDF Vectorizer
  -> Logistic Regression
  -> Phishing or Legitimate
```

### TF-IDF configuration

- Uses unigrams and bigrams.
- Converts text to lowercase.
- Removes English stop words.
- Converts text into sparse numeric features.

### Logistic Regression configuration

- Maximum iterations: 1000
- Class weighting: balanced
- Holdout test data: 20%
- Random seed: 42
- Stratified train/test splitting
- Five-fold stratified cross-validation
- Final saved model is refitted on all cleaned rows

When the public corpus is present, the trainer also normalizes the source labels, removes empty/oversized messages, deduplicates exact text, and excludes conflicting-label duplicates before evaluation. The trained pipeline is serialized to `models/email_detector.joblib`.

## 7. Email Prediction Workflow

After the user submits an email:

1. The text must contain at least 15 characters.
2. The model is loaded through Streamlit's resource cache.
3. `predict_proba()` returns class probabilities.
4. The probability for the phishing class is identified; the classifier uses a 70% phishing decision threshold rather than the library's default 50%.
6. Rule-based inspection calculates a separate rule score.
7. A final threat score is calculated.
8. The prediction, score, timestamp, and signed-in account email are stored in scan history. Raw email text is not stored.

The threat score is:

```python
score = round(phishing_probability * 70 + rule_score * 0.30)
```

The final score is constrained to the range 0-100.

An email is marked risky when the phishing probability reaches 70%, the combined score reaches 55 or more, high-risk language indicators are detected, a URL receives a high-caution assessment, or an attachment raises a strong warning. An ordinary HTTP link that only receives a review warning is not by itself enough to label the message phishing. The threshold reduced false positives on the fixed holdout split, with lower phishing recall; all results remain estimates and require current, independently labeled data.

## 8. Rule-Based and Language-Pattern Inspection

The rule engine identifies:

- Urgent or immediate-action language
- Password and OTP requests
- Banking and credit-card details
- Account suspension or blocking claims
- Prize and gift-card claims
- Requests to click links
- KYC requests
- HTTP/HTTPS URLs
- Numeric-IP URLs
- Urgency and threat language
- Emotional manipulation and impersonation cues
- Requests for confidential information or payment
- URL shorteners, punycode hostnames, embedded credentials, and non-HTTPS links

The rule score includes:

- Up to 48 points for matched suspicious terms
- Up to 24 points for detected URLs
- 20 points for numeric-IP URLs
- 15 points for credential or banking terms
- 10 points for urgency terms

The score is capped at 100.

These local pattern checks make the result easier to explain, but can produce false positives or false negatives. URL checks do not visit the destination or inspect live reputation and do not establish that a link is safe.

## 9. Security assistant and recommendations

The assistant answers common questions about the latest analysis:

- **Why was this flagged?** Summarizes the model classification, threat score, language patterns, and URL-pattern findings.
- **What should I do?** Returns actions based on the detected indicators, such as independently verifying the sender, avoiding unexpected links, and changing a password if it was shared.
- **Can I click this link?** Reviews visible URL patterns and explicitly states that no live reputation check or safety guarantee is available.

The assistant uses the local Ollama chat API with the Qwen 2.5 3B model by default. It sends scan context and the email text to the local service at `127.0.0.1:11434`; no external AI provider or API key is used. If Ollama or the selected model is unavailable, the app clearly indicates that it is using the deterministic local fallback instead. Email text remains in Streamlit session state and is not stored in SQLite.

## 10. Scan History and Analytics

For every analysis, `history.py` stores:

- Logged-in account email
- Prediction
- Threat score
- Scan date and time

The dashboard displays account-scoped:

- Total scans
- Phishing count
- Legitimate count
- Phishing percentage
- Scan trends and threat-score comparisons
- Filterable scan records with CSV export

Both history lookup and dashboard analytics filter records using the signed-in account email. The top navigation exposes the Analyze page and the Security dashboard.

## 10. Model Evaluation

A training run using the cleaned public corpus produced:

| Holdout metric | Legitimate | Phishing |
|---|---:|---:|
| Precision | 0.99 | 0.98 |
| Recall | 0.99 | 0.98 |
| F1-score | 0.99 | 0.98 |

- Holdout accuracy: 98.5% (3,503 samples)
- Holdout balanced accuracy: 98.5%
- Five-fold accuracy: 98.2% ± 0.2%
- Five-fold balanced accuracy: 98.2% ± 0.2%
- Five-fold phishing recall: 98.4% ± 0.3%

These metrics measure performance on random splits of one historical public corpus after exact-duplicate and conflicting-label cleanup. Near-duplicates, source-specific patterns, old email content, and noisy spam/phishing labels may still inflate the scores. They are not independent validation on current or organization-specific inboxes and must not be presented as production accuracy.

## 11. Strengths

- Complete end-to-end prototype.
- Interactive Streamlit interface.
- Combined ML and rule-based analysis.
- Password hashing with an individual random salt.
- Persistent account and scan data.
- Cached model loading.
- Clear explanatory UI for detected terms and URLs.
- Account-scoped analytics and scan history.
- Public-corpus training with duplicate/conflict cleanup and cross-validation reporting.

## 12. Limitations and Security Risks

### Model limitations

- The 50-row fallback is too small to estimate generalization when the public corpus is unavailable.
- Poor coverage of modern phishing techniques.
- High risk of data leakage if sample language is reused between sets.
- The public corpus is historical, may conflate spam with phishing, and does not represent every current attack.
- Random splits do not test generalization across organizations, campaigns, or time periods.
- Cannot inspect attachments or email headers.
- Cannot verify domains or inspect malicious URL destinations.
- Does not detect business-email compromise based on sender reputation or context.

### Application limitations

- CAPTCHA is simple arithmetic and is not anti-bot protection.
- Session authentication is suitable only for a local prototype.
- The application does not implement password reset or account recovery.
- Database records may expose personal email addresses.
- No role-based access control or administrator controls exist.
- The app uses a local SQLite database, not a managed multi-user database.
- The threat score is an estimate, not a calibrated probability.

### Security recommendations

1. Add server-side session security and secure session secret configuration.
2. Add rate limiting and stronger anti-automation controls.
3. Move authentication and threat data to a secure backend database for deployment.
4. Add HTTPS and environment-based secrets when deployed.
5. Avoid storing raw email content for unnecessarily long periods.
6. Collect recent, authorized, representative labeled emails and maintain a separate time/source-held-out test set.
7. Monitor precision, phishing recall, false-positive rate, and false-negative rate after deployment.
8. Add URL reputation, domain, DNS, and redirection analysis.
9. Add email-header analysis, safe attachment scanning, and URL sandboxing.
10. Use the score only as a warning mechanism, never as the sole decision authority.

## 13. Recommended Future Work

1. Evaluate on recent emails labeled by qualified reviewers, split by time or source.
2. Audit and improve public-corpus label quality, particularly the spam/phishing distinction.
3. Add explainable feature weights or SHAP-based explanations.
4. Analyse email headers and domains.
5. Implement link reputation and destination inspection.
6. Add safe attachment and macro analysis.
7. Add automated unit, integration, and account-isolation tests.
8. Add CI model-quality gates and monitor changes in false-positive/false-negative rates.

## 14. Conclusion

SecureMail AI demonstrates an educational workflow: account registration, authenticated access, text preprocessing, local ML classification, rule-based risk analysis, account-scoped scan storage, and an interactive dashboard.

The project is suitable for demonstration or coursework. Although the public-corpus benchmark is substantially larger than the original demo set, its age, label noise, and random-split design limit real-world conclusions. The system remains an educational prototype; its reported metrics should not be presented as production performance.
