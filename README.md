# 🛡️ ScamShield X

### AI-Powered Digital Safety Intelligence

ScamShield X is an AI-powered scam detection platform designed to identify and analyze suspicious **messages, screenshots, and URLs** before they become a financial or security threat.

It combines **machine learning, OCR, URL analysis, behavioral intelligence, and threat signals** to provide users with an understandable risk assessment.

🌐 **Live Prototype:** https://scamshield-x-ftwa295etzdwd25qk7vqdg.streamlit.app

🐙 **GitHub Repository:** https://github.com/mounikaperumalapalli70-pixel/ScamShield-X

---

## 🎯 Problem Statement

Online scams are becoming increasingly sophisticated.

Attackers use:

* Phishing messages
* Fake payment requests
* Fraudulent websites
* Impersonation
* Urgent account warnings
* Malicious links
* Fake offers and rewards
* Social engineering techniques

Many users cannot easily determine whether a message, screenshot, or URL is legitimate.

ScamShield X aims to provide a simple AI-powered layer of protection that helps users understand potential threats before interacting with them.

---

## 💡 Our Solution

ScamShield X allows users to submit suspicious content through three analysis modes:

### 💬 1. Message Analysis

Users can paste a suspicious SMS, email, WhatsApp message, or other text.

The system analyzes the content using machine-learning and behavioral signals to determine whether it appears suspicious.

### 📸 2. Screenshot Analysis

Users can upload a screenshot containing suspicious content.

The platform extracts text from the image using **OCR (Optical Character Recognition)** and analyzes the extracted content for potential scam indicators.

### 🌐 3. URL Analysis

Users can submit a suspicious URL.

ScamShield X analyzes the URL and associated signals to identify potentially dangerous or suspicious links.

---

## ✨ Key Features

* 🤖 AI-powered scam detection
* 💬 Suspicious message analysis
* 📸 Screenshot-based scam detection
* 🔍 OCR-powered text extraction
* 🌐 URL threat analysis
* ⚠️ Risk assessment
* 🧠 Behavioral intelligence
* 🛡️ Threat signal analysis
* 📊 Machine-learning based prediction
* 🎨 Modern security-focused interface
* ☁️ Publicly accessible web prototype

---

## 🧠 AI & Machine Learning

ScamShield X uses a trained machine-learning model to classify suspicious content.

The project contains a trained scam detection model and supporting analysis engines.

The system combines multiple signals rather than relying only on a single keyword.

### Analysis Pipeline

```text
User Input
    │
    ├── Message ──────────────┐
    │                         │
    ├── Screenshot → OCR ─────┤
    │                         │
    └── URL ──────────────────┤
                              ↓
                    Feature & Threat Analysis
                              ↓
                     Machine Learning Model
                              ↓
                       Risk Assessment
                              ↓
                     ScamShield X Result
```

---

## 🏗️ System Architecture

```text
                    ┌──────────────────────┐
                    │      User Input      │
                    └──────────┬───────────┘
                               │
              ┌────────────────┼────────────────┐
              ↓                ↓                ↓
        ┌───────────┐    ┌───────────┐    ┌───────────┐
        │  Message  │    │ Screenshot│    │    URL    │
        └─────┬─────┘    └─────┬─────┘    └─────┬─────┘
              │                │                │
              │          ┌─────▼─────┐          │
              │          │    OCR     │          │
              │          └─────┬─────┘          │
              │                │                │
              └────────────────┼────────────────┘
                               ↓
                    ┌────────────────────┐
                    │ Threat Intelligence│
                    │ & Feature Analysis │
                    └─────────┬──────────┘
                              ↓
                    ┌────────────────────┐
                    │ Machine Learning    │
                    │ Scam Detection      │
                    └─────────┬──────────┘
                              ↓
                    ┌────────────────────┐
                    │ Risk Assessment     │
                    └─────────┬──────────┘
                              ↓
                    ┌────────────────────┐
                    │ ScamShield X Result │
                    └────────────────────┘
```

---

## 🛠️ Technology Stack

### Frontend / Interface

* Streamlit
* HTML
* CSS

### Programming

* Python

### Machine Learning

* Scikit-learn
* Trained scam detection model
* Feature-based classification

### AI / Analysis Components

* OCR-based text extraction
* Message analysis
* URL analysis
* Behavioral risk analysis
* Threat signal processing

### Development Tools

* Visual Studio Code
* Git
* GitHub
* Streamlit Community Cloud

---

## 📁 Project Structure

```text
ScamShield-X/
│
├── app.py
├── ai_agent.py
├── graph_engine.py
├── hybrid_engine.py
├── ocr_engine.py
├── predict.py
├── risk_engine.py
├── url_analyzer.py
│
├── train_model.py
├── train_real_model.py
├── test_real_model.py
│
├── requirements.txt
├── README.md
├── LICENSE
├── .gitignore
│
├── data/
│   ├── download_dataset.py
│   ├── prepare_dataset.py
│   └── scam_dataset.csv
│
├── models/
│   ├── scam_model.pkl
│   └── scam_model_real.pkl
│
├── ui/
│   └── style.css
│
└── assets/
```

---

## ⚙️ Installation

### 1. Clone the repository

```bash
git clone https://github.com/mounikaperumalapalli70-pixel/ScamShield-X.git
```

### 2. Enter the project directory

```bash
cd ScamShield-X
```

### 3. Create a virtual environment

```bash
python -m venv venv
```

### 4. Activate the virtual environment

#### Windows

```powershell
venv\Scripts\activate
```

### 5. Install dependencies

```bash
pip install -r requirements.txt
```

### 6. Run the application

```bash
streamlit run app.py
```

The application will be available at:

```text
http://localhost:8501
```

---

## 🚀 Live Demo

Try ScamShield X online:

**https://scamshield-x-ftwa295etzdwd25qk7vqdg.streamlit.app**

The live prototype allows users to interact with the system without installing the project locally.

---

## 🧪 Example Use Case

A user receives a message:

> "URGENT: Your bank account will be blocked today. Verify your account immediately using the link below."

Instead of clicking the link, the user can submit the message to ScamShield X.

The platform analyzes the content and provides a risk assessment based on suspicious characteristics and threat signals.

This helps users make a safer decision before interacting with potentially malicious content.

---

## 🔐 Security Approach

ScamShield X is designed around a **pre-interaction security model**.

Instead of waiting until a user clicks a suspicious link or responds to a scammer, the system encourages users to analyze potentially dangerous content first.

```text
Receive suspicious content
          ↓
Analyze with ScamShield X
          ↓
Understand potential risk
          ↓
Make an informed decision
```

---

## 🌍 Potential Impact

ScamShield X can help:

* Students identify suspicious messages
* Families recognize common online scams
* Users evaluate suspicious links
* Organizations improve digital safety awareness
* Non-technical users understand potential threats

The broader goal is to make scam detection **accessible, understandable, and proactive**.

---

## 🔮 Future Enhancements

Planned improvements include:

* Real-time browser protection
* WhatsApp and SMS integration
* Email phishing detection
* Multilingual scam detection
* Improved URL reputation analysis
* Explainable AI risk factors
* Continuous threat intelligence updates
* Mobile application
* User reporting and community threat intelligence
* More advanced behavioral analysis

---

## 🎥 Demo

A complete demonstration video will showcase:

1. ScamShield X interface
2. Suspicious message detection
3. Screenshot/OCR analysis
4. URL analysis
5. Risk assessment
6. AI/ML architecture
7. Real-world use case

---

## 👥 Team

**ScamShield X**

Built as a hackathon prototype focused on improving digital safety through artificial intelligence and machine learning.

---

## 📜 License

This project is licensed under the terms specified in the repository's `LICENSE` file.

---

## ⭐ Support

If you find ScamShield X useful, consider giving the repository a ⭐ on GitHub.

**Stay alert. Think before you click.**

# ScamShield X 🛡️
