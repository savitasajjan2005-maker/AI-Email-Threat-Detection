# 🛡️ 1. Intelligent Phishing Email Detection and Prevention System

An AI-based web application that detects potentially phishing and legitimate emails using Machine Learning. The system provides email threat analysis, secure user authentication, scan history, and security analytics through an interactive Streamlit dashboard.

## 🚀 Features

### 1. User Authentication
- User registration and login.
- Mathematical CAPTCHA verification.
- Password hashing for secure password storage.
- Logout functionality.

### 2. AI Email Threat Detection
- Classifies emails as Phishing or Legitimate.
- Uses TF-IDF for text feature extraction.
- Uses Logistic Regression for classification.
- Uses a 70% phishing-probability decision threshold; risk rules can still flag strong suspicious language, URLs, or attachments.
- Runs through the app's local model; no external AI service or API key is required.
- Calculates an estimated threat score.
- Identifies suspicious keywords.
- Shows which submitted terms increase or decrease the model's phishing risk.
- Reports holdout and 5-fold cross-validation accuracy, then trains the saved model on all labeled examples.
- Uses a larger public email corpus when downloaded; otherwise falls back to the small demo dataset.
- Reports phishing recall as well as accuracy so missed phishing examples are visible.
- Public-corpus scores are not a guarantee of current, real-world performance.
- The higher threshold reduces false alarms but may miss more phishing messages; the score is an educational estimate, not a safety guarantee.

### 3. Suspicious URL Detection
- Extracts URLs from email content.
- Flags visible URL patterns such as IP-address hosts, URL shorteners, punycode, embedded credentials, and non-HTTPS links.
- Never visits links or claims a URL is safe; findings are local pattern checks, not live reputation analysis.

### 4. Email behavior analysis and security recommendations
- Detects language patterns associated with urgency, threats, emotional manipulation, impersonation, and requests for sensitive information or payment.
- Generates practical recommendations from the model result, language indicators, and URL findings.
- Clearly labels these checks as heuristics; they can produce false positives or miss threats.

### 5. AI email security assistant
- Chat about the latest scan with prompts such as “Why was this flagged?”, “What should I do?”, and “Can I click the link?”.
- Uses the local Ollama LLM (default: Qwen 2.5 3B) to generate scan-grounded answers without sending email content to an external AI service.
- Falls back transparently to the built-in offline rule-based assistant if Ollama or the selected model is unavailable.
- Never claims a link is safe; it cannot verify a website's live reputation.

### 6. Email Attachment Scanning
- Upload one or more attachments up to 5 MB each.
- Extract text locally from plain text, email, HTML, CSV, JSON, XML, log, Markdown, and RTF files.
- Flag executable and script extensions, macro-enabled Office documents, double extensions, suspicious archives, and dangerous files inside ZIP archives.
- Clearly mark PDF and Office content that is not text-scannable, since this prototype does not perform malware sandboxing or antivirus scanning.

### 7. Email Scan History
- Stores email scan records in SQLite.
- Displays previous predictions.
- Shows threat scores and scan dates.

### 8. Security Analytics Dashboard
- Displays total emails scanned.
- Counts phishing and legitimate emails.
- Filters scan history by date, classification, and threat score.
- Shows scan trends, threat-score comparisons, and account-specific metrics.
- Provides a searchable, sortable scan table with filtered CSV export.

### 9. Application Navigation
- Switch between email analysis, the security assistant, and the security dashboard using the top navigation.
- Access scan history and dashboard filters from the dashboard.

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| Python | Programming language |
| Streamlit | Web application interface |
| Scikit-learn | Machine Learning |
| Pandas | Data processing |
| Streamlit charts | Interactive data visualization |
| SQLite | Database |
| TF-IDF | Text feature extraction |
| Logistic Regression | Email classification |
| Ollama + Qwen 2.5 3B | Local large-language-model chat |
| Joblib | Model storage |
| Python `urllib` | Local Ollama API connection |

## 📁 Project Structure

```text
AI_Email_Threat_Detection/
│
├── app.py
├── app_pages/
│   └── security_assistant.py
├── security_analysis.py
├── local_ai.py
├── train_model.py
├── history.py
├── requirements.txt
├── README.md
├── tests/
│   ├── test_local_ai.py
│   └── test_security_analysis.py
│
├── data/
│   ├── emails.csv
│   └── phishing_email_public.csv  (downloaded separately; ignored by Git)
│
├── models/
│   └── email_detector.joblib
│
└── users.db
```

`users.db` is generated locally when the application runs and should not be uploaded to GitHub.

## ⚙️ Installation and Setup

### Step 1: Clone the repository

```bash
git clone https://github.com/savitasajjan2005-maker/savita-.git
```

### Step 2: Open the project folder

```bash
cd savita-
```

### Step 3: Create a virtual environment

```bash
python -m venv .venv
```

### Step 4: Activate the virtual environment

Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

### Step 5: Install dependencies

```bash
python -m pip install -r requirements.txt
```

### Step 6: Download the public training dataset (recommended)

In PowerShell, from the project folder:

```powershell
New-Item -ItemType Directory -Force -Path data\kaggle | Out-Null
curl.exe -L --fail --output $env:TEMP\phishingemails.zip "https://www.kaggle.com/api/v1/datasets/download/subhajournal/phishingemails"
Expand-Archive -Path $env:TEMP\phishingemails.zip -DestinationPath data\kaggle -Force
```

The trainer prefers `data/kaggle/Phishing_Email.csv`, then falls back to `data/phishing_email_public.csv` or `data/emails.csv`. The Kaggle source is the [Phishing Email Detection dataset](https://www.kaggle.com/datasets/subhajournal/phishingemails), licensed under LGPL-3.0. It contains historical email data and labels that may include ordinary spam; review the license and data before redistribution or deployment.

### Step 7: Train the Machine Learning model

```bash
python train_model.py
```

The trainer removes empty, oversized, duplicate, and conflicting-label examples, reports holdout and cross-validation metrics, then fits the saved model on all remaining data. Exact-duplicate removal does not prevent all source or time-based leakage; a recent, independently labeled test set is needed to estimate performance on current inboxes.

### Step 8: Set up the local AI chat model

Install [Ollama](https://ollama.com/download), then download the default model:

```powershell
ollama pull qwen2.5:3b
```

Ollama must be running while using the AI chat page. The app connects only to the local Ollama service at `127.0.0.1:11434`; it requires no API key. To use another model available in Ollama, set `OLLAMA_MODEL` before starting Streamlit. If Ollama is unavailable, the chat page reports this and uses the built-in offline helper.

### Step 9: Run the application

```bash
python -m streamlit run app.py
```

The application will open in your browser.

## 📊 How It Works

1. The user registers or logs in using the authentication page.
2. The user enters an email subject and message.
3. The application extracts text features using TF-IDF.
4. The trained Logistic Regression model predicts the email category.
5. The system calculates an estimated threat score.
6. Suspicious keywords and URLs are identified.
7. Local language-pattern analysis highlights behavior indicators, and the app generates security recommendations.
8. The security assistant sends the latest scan context and email text to the local Ollama LLM; if unavailable, it transparently uses the offline helper. Email content is not sent to an external AI service.
9. Scan results are stored in the SQLite database.
10. The analytics dashboard displays email security statistics.

Run the focused feature tests with:

```bash
python -m unittest discover -s tests -v
```

## 🔮 Future Enhancements

- Live malicious URL reputation analysis.
- PDF security report generation.
- Admin dashboard and user management.
- Improved phishing detection using larger datasets.

## ⚠️ Disclaimer

This project is an educational Machine Learning prototype. Its predictions and threat scores are estimates and are not guaranteed to identify all phishing attacks. Do not use it as the sole method of real-world email security.

## 👩‍💻 Project Information

**Project:** 1. Intelligent Phishing Email Detection and Prevention System  
**Domain:** Artificial Intelligence and Machine Learning  
**Interface:** Streamlit  
**Language:** Python