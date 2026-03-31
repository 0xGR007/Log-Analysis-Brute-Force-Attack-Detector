# System Architecture: SIEM/SOC Migration

## Overview
This document outlines the migration of a decentralized script-based project into an explicit **Hub-and-Spoke SIEM Architecture** (Security Information and Event Management). 

The goal of this architectural blueprint is to match professional enterprise environments (like Wazuh or Splunk) physically isolating Log Collection, Parsing, Correlation, and Incident Response into micro-service layers wrapped under a localized Flask backend.

## Layer 1: Ingestion (The Spoke)
Directory: `/ingestion/` & `/agents/`
- **Goal:** To ingest logs from *any* source, not just local files.
- **`agents/lightweight_agent.py`**: A remote python script that tails endpoints externally, converting flat logs into JSON, and securely shipping them to our Central Server via REST API (`/api/ingest`).
- **`ingestion/syslog_server.py`**: A local listener accepting standard UDP/TCP 514 syslog traffic seamlessly.

## Layer 2: Decoders (Normalization)
Directory: `/rules/decoders.yaml` & `/core/decoders.py`
- **Goal:** To convert unstructured gibberish into standardized Objects.
- **Mechanism:** Logs flow into `decoders.py`. The system reads the `.yaml` regex constraints dynamically, matching strings to `[status, src_ip, user]` dynamically allowing any log (Apache, VPN, SSH) to be fed into identical security models natively.

## Layer 3: The Engine (Analysis & Correlation)
Directory: `/rules/rules.yaml` & `/core/engine.py` & `/core/incidents.py`
- **Goal:** Intelligent risk grouping. 
- **Mechanism:** Instead of Python `if` statements dictating threat parameters, the `engine.py` maps JSON objects against explicit `.yaml` logic.
- **Incident Engine**: If an IP hits 5 Brute Force alerts within 24 hours, `incidents.py` clusters them logically into an "Attacker Campaign" assigning a Lifecycle State (`New -> Investigating -> Resolved`) so SOC Analysts can assign tracking notes.

## Layer 4: Real-Time UI (SocketIO)
Directory: `app.py` & `/static/js/socket.js`
- **Goal:** Remove asynchronous HTTP lagging.
- **Mechanism:** Utilizing `Flask-SocketIO`, when `engine.py` commits a threat to the SQLite database, it simultaneously pushes an Eventlet WebSocket payload to the Browser executing native DOM modifications immediately, creating true real-time feedback loops.
