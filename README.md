# Real-Time SIEM & Log Analysis Detection System

A next-generation Security Information and Event Management (SIEM) prototype bridging local network administration bounds with distributed agent capabilities. This system serves as a highly scalable Python-based Security Operations Center (SOC) framework structurally mimicking Wazuh/Splunk implementations.

## Architectural Capabilities
1. **Multi-Source Ingestion Framework:** 
   Native API ingestors (`/api/ingest`) map payloads globally matching the remote `lightweight_agent.py` securely tailing endpoints offline.
2. **Abstract Rule Decoding Models:** 
   Hardcoded condition checks have transitioned exclusively to declarative YAML implementations mapping OSSEC logic parameters smoothly (See `rules/`).
3. **File Integrity Monitoring (FIM):**
   Agent threads calculate continuous SHA256 integrity mapping securely warning operators regarding configuration breaches via `syscheck` outputs proactively.
4. **WebSocket Native Rendering:** 
   React-styled WebSockets (Flask-SocketIO/Eventlet) eliminate server blocking asynchronously pushing metrics dynamically natively altering the GUI securely globally!
5. **Stateful Incident Aggregation:** 
   Rather than raw data-spillage handling thousands of raw alerts, the backend groups correlated timeline strikes natively onto Unified Tickets (`#INC-XXX`) enabling Threat Profiles (e.g. `/attacker/8.8.8.8`) securely locally.
6. **Auto-Releasing Blockades:** 
   Block lists natively leverage independent daemon chron-schedulers intelligently lifting bounds organically tracking `audit_logs` securely natively.

## Bootstrapping 
1. `pip install -r requirements.txt` (Flask, SocketIO, Eventlet, PyYAML)
2. `python app.py` launches the Core Pipeline.
3. Access `http://127.0.0.1:5000` via Browser locally natively.
4. From another terminal, execute `python agents/lightweight_agent.py` targeting endpoints dynamically.
