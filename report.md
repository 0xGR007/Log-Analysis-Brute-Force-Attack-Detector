# Project Report: Real-Time Log Analysis and Threat Detection

## 1. Executive Summary
This report details the architectural implementations and technical choices made while developing the Real-Time Brute Force Mitigation Dashboard. Designed explicitly for security administrators monitoring Linux endpoints, the solution leverages a hybrid background daemon and stateful memory algorithms to bypass the static limitations typical of historical SIEM evaluation products.

## 2. Technical Implementation
### 2.1 Backend Pipeline
- **Environment:** Dedicated Flask WSGI app routing standard REST API hooks securely wrapped inside Session middleware logic.
- **Ingestion Daemon:** Rather than relying upon humans to push manual refresh interfaces, `modules/monitor.py` wraps the `threading` package to perpetually invoke `tail`-like functions on structured directories securely outside the main HTTP server threads.

### 2.2 Threat Algorithms (Detector Module)
Threat vectors strictly map to a dynamic parameter configuration file located in SQLite.
- **Short-Term Aggression:** Triggers specific blocks mapping X-fails targeting unique objects recursively (`< 60s` bounds).
- **Horizontal Slow-Bleed Targeting:** Identifies advanced attack vectors spacing out login violations across multi-hour timelines ensuring persistent, low-volume scripts are accurately flagged.
- **Location Enrichment Context:** Suspicious payload variables are securely passed into an internal `requests.get` loop executing GET calls against the parsing endpoint `ip-api.com` without halting internal input IO handling exceptions appropriately.

### 3. Conclusion & Theoretical System Limitations
The delivered pipeline validates the hypothesized capabilities to efficiently model and track anomalies against legacy Python dictionaries accurately scaling the prototype safely.

#### Explicit Project Limitations (Scope Management)
- **Single-Thread SQLite Volatility**: Given its explicit academic deployment status, the SQLite engine heavily throttles massive concurrent execution writes, which inherently restricts its enterprise deployment suitability without migrating the `DATABASE_PATH` exclusively toward abstracting PostgreSQL clusters.
- **Parser Formatting Integrity**: All log parsing assumptions expect perfect Ubuntu-style `sshd` inputs parsing failures aggressively.
- **Reactive Firewall Integrity**: The `Response Module` currently executes a benign simulation tracking IP schemas into isolated blacklists, and remains disconnected from underlying Operating System packet filters (`ufw`/`firewalld`) to guarantee non-destructive academic deployment and runtime execution limits.
