import re
import yaml
import os
from datetime import datetime

class DecoderEngine:
    def __init__(self, rules_dir="rules"):
        self.decoders = []
        decoder_file = os.path.join(rules_dir, "decoders.yaml")
        if os.path.exists(decoder_file):
            with open(decoder_file, 'r') as f:
                raw_decoders = yaml.safe_load(f) or []
                for entry in raw_decoders:
                    if 'decoder' in entry:
                        d = entry['decoder']
                        if 'regex' in d:
                            d['compiled_regex'] = re.compile(d['regex'])
                        self.decoders.append(d)
        
        # Base syslog pattern logic mapping roughly to Wazuh's pre-decoder
        self.base_pattern = re.compile(r"^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:]+):\s+(.*)$")

    def parse_line(self, line):
        """
        Executes Phase 1 (Pre-decoding Syslog header) and Phase 2 (Regex Matching metadata)
        """
        match = self.base_pattern.match(line.strip())
        if not match:
            # Fallback for non-syslog wrapped raw strings
            return self._apply_decoders(line.strip(), "unknown", line.strip(), datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

        timestamp_str, host, service, message = match.groups()
        
        # Parse Timestamp normalized to ISO format dynamically
        current_year = datetime.now().year
        try:
            timestamp = datetime.strptime(f"{current_year} {timestamp_str}", "%Y %b %d %H:%M:%S")
        except ValueError:
            timestamp = datetime.now()
            
        timestamp_iso = timestamp.strftime("%Y-%m-%d %H:%M:%S")
        
        return self._apply_decoders(message, service, line.strip(), timestamp_iso)

    def _apply_decoders(self, message, service, raw_log, timestamp):
        """
        Maps the unstructured message string to the YAML patterns.
        """
        result = {
            "timestamp": timestamp,
            "raw_log": raw_log,
            "service": service,
            "status": "unknown"
        }
        
        for d in self.decoders:
            # Enforce program_name restriction (e.g. only parse ssh logs with sshd regex)
            if 'program_name' in d and d['program_name'] not in service:
                continue
            
            if 'compiled_regex' in d:
                match = d['compiled_regex'].search(message)
                if match:
                    order = [x.strip() for x in d.get('order', '').split(',')]
                    groups = match.groups()
                    for idx, field in enumerate(order):
                        if idx < len(groups):
                            result[field] = groups[idx]
                    
                    if 'status' in d:
                        result['status'] = d['status']
                    
                    result["decoder_name"] = d.get('name', 'custom')
                    return result
        
        return None # No explicit threat match
