# FileGuard – File Integrity Monitoring System

FileGuard is a Python-based File Integrity Monitoring (FIM) system that monitors files and detects unauthorized or unexpected changes using SHA-256 cryptographic hashing.

It provides a Flask-based web dashboard to visualize file changes, security events, file hashes, and monitoring activity.

## Features

- **SHA-256 Hashing:** Generates unique cryptographic hashes for monitored files.
- **File Modification Detection:** Detects changes in existing files.
- **New File Detection:** Identifies newly added files.
- **File Deletion Detection:** Detects deleted files.
- **Automatic Monitoring:** Dashboard automatically scans every 10 seconds while running.
- **Security Dashboard:** Displays file statistics and monitoring status.
- **Threat Severity Indicators:** Categorizes detected events as HIGH, MEDIUM, or SAFE using predefined rules.
- **Event Timestamps:** Displays the date and time of scans and detected events.
- **Security Event History:** Maintains a log of security events.
- **Monitored Files:** Displays file names and their SHA-256 hashes.
- **Event Filtering:** Filters security events by severity.

## Technologies Used

- Python
- Flask
- HTML
- CSS
- JavaScript
- SQLite is not required for the current implementation.
- SHA-256 Hashing
- JSON

## Project Structure

```text
FileGuard/
│
├── app.py
├── monitor.py
├── requirements.txt
├── README.md
├── baseline.json
├── security.log
│
├── monitored_files/
│
└── templates/
    └── index.html
```

## Installation and Setup

### 1. Clone the repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
```

### 2. Open the project directory

```bash
cd FileGuard
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Run the application

```bash
python app.py
```

### 5. Open the dashboard

Visit:

```text
http://127.0.0.1:5000
```

## How It Works

1. FileGuard calculates SHA-256 hashes of files inside the monitored directory.
2. It stores the initial file hashes in a baseline JSON file.
3. During subsequent scans, current hashes are compared with the stored baseline.
4. Differences are classified as modified, new, or deleted files.
5. Detected events are displayed on the web dashboard and recorded in the security log.

## Security Severity Levels

| Severity | Description |
|---|---|
| HIGH | Modified or deleted files |
| MEDIUM | Newly detected files |
| SAFE | No changes detected |

Severity levels are predefined indicators and do not confirm whether a file is malicious.

## Project Objective

The objective of FileGuard is to provide a simple and accessible way to monitor file integrity and identify unexpected changes that may indicate potential security issues.

## Limitations

- FileGuard detects changes but does not prevent them.
- It is not an antivirus or malware detection engine.
- Automatic browser-based scanning requires the Flask application and dashboard to remain running.
- The baseline should be protected against unauthorized modification.

## Future Scope

- Email and real-time security alerts.
- User authentication and access control.
- Secure baseline storage.
- Advanced anomaly detection.
- Monitoring multiple directories.
- Detailed security reports.

---

**FileGuard – File Integrity Monitoring System**

Developed as a cybersecurity project.