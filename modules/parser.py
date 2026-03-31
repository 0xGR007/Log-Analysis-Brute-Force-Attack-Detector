import re
from datetime import datetime

class LogParser:
    def __init__(self):
        # Sample log regex for typical Linux auth.log
        # e.g., "Mar 31 10:15:01 server1 sshd[1234]: Accepted password for admin from 192.168.1.50 port 52312 ssh2"
        # Groups: 1=Timestamp, 2=Host, 3=Service, 4=Message
        self.base_pattern = re.compile(r"^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:]+):\s+(.*)$")
        
        # Sub-patterns to extract login details
        self.failed_pattern = re.compile(r"Failed password for (?:invalid user )?(.*?) from (\d+\.\d+\.\d+\.\d+)")
        self.accepted_pattern = re.compile(r"Accepted (?:password|publickey) for (.*?) from (\d+\.\d+\.\d+\.\d+)")

    def parse_line(self, line):
        """
        Parses a single line of auth.log and returns a dictionary with extracted fields.
        """
        match = self.base_pattern.match(line.strip())
        if not match:
            return None

        timestamp_str, host, service, message = match.groups()
        
        # Attempt to parse timestamp (assume current year since log doesn't provide it)
        current_year = datetime.now().year
        try:
            timestamp = datetime.strptime(f"{current_year} {timestamp_str}", "%Y %b %d %H:%M:%S")
        except ValueError:
            timestamp = datetime.now()
            
        result = {
            "timestamp": timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            "host": host,
            "service": service,
            "raw_log": line.strip()
        }

        # Check for login failure
        fail_match = self.failed_pattern.search(message)
        if fail_match:
            result["status"] = "failed"
            result["username"] = fail_match.group(1)
            result["source_ip"] = fail_match.group(2)
            return result

        # Check for login success
        success_match = self.accepted_pattern.search(message)
        if success_match:
            result["status"] = "success"
            result["username"] = success_match.group(1)
            result["source_ip"] = success_match.group(2)
            return result

        # Irrelevant log line
        return None
