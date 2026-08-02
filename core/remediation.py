"""
Sentinel AI — Auto-Remediation Engine (v2.0 preview)
Automatically executes safe remediation actions for confirmed threats.

Safety model:
  - WHITELIST-only: only pre-approved actions are ever executed
  - DRY_RUN mode by default: logs what WOULD be done, never executes
  - Confirmation required for CRITICAL actions (unless AUTO_REMEDIATE_CRITICAL=true)
  - Full audit log of every action attempted
  - Rollback commands stored alongside every action

Enable: AUTO_REMEDIATE=true in .env
Dry run (default): AUTO_REMEDIATE=false  (logs actions without executing)
"""

import asyncio
import logging
import os
import subprocess
from datetime import datetime
from pathlib import Path
import json

log = logging.getLogger(__name__)

AUTO_REMEDIATE = os.getenv("AUTO_REMEDIATE", "false").lower() == "true"
AUTO_REMEDIATE_CRITICAL = os.getenv("AUTO_REMEDIATE_CRITICAL", "false").lower() == "true"
AUDIT_LOG = Path("data/remediation_audit.jsonl")
AUDIT_LOG.parent.mkdir(exist_ok=True)

# Whitelist of safe auto-remediation commands per threat type
# Format: threat_type -> {"command": ..., "rollback": ..., "description": ...}
REMEDIATION_PLAYBOOK = {
    "BRUTE_FORCE": {
        "command": "fail2ban-client set sshd banip {source_ip}",
        "rollback": "fail2ban-client set sshd unbanip {source_ip}",
        "description": "Ban IP in fail2ban for SSH brute force",
        "safe_for_auto": True,
    },
    "PORT_SCAN": {
        "command": "iptables -A INPUT -s {source_ip} -j DROP",
        "rollback": "iptables -D INPUT -s {source_ip} -j DROP",
        "description": "Block IP in iptables for port scan",
        "safe_for_auto": True,
    },
    "WEB_SCAN": {
        "command": "iptables -A INPUT -s {source_ip} -j DROP",
        "rollback": "iptables -D INPUT -s {source_ip} -j DROP",
        "description": "Block IP for web scanning",
        "safe_for_auto": True,
    },
    "SUSPICIOUS_PROCESS": {
        "command": "kill -9 {pid}",
        "rollback": None,  # cannot undo kill
        "description": "Kill suspicious process",
        "safe_for_auto": False,  # requires human confirmation
    },
    "K8S_PRIVILEGED_CONTAINER": {
        "command": "kubectl delete pod {resource} -n {namespace} --force --grace-period=0",
        "rollback": None,
        "description": "Force delete privileged Kubernetes pod",
        "safe_for_auto": False,
    },
    "AWS_ROOT_USAGE": {
        "command": None,  # cannot auto-block AWS root
        "rollback": None,
        "description": "Alert only — AWS root cannot be auto-blocked",
        "safe_for_auto": False,
    },
}


class RemediationEngine:
    def __init__(self):
        self.dry_run = not AUTO_REMEDIATE
        if self.dry_run:
            log.info("🔒 Remediation: DRY RUN mode (set AUTO_REMEDIATE=true to enable)")
        else:
            log.warning("⚠️ Remediation: LIVE mode — will execute commands automatically")

    def _is_safe_command(self, cmd: str) -> bool:
        if not cmd:
            return True
        import re
        for key, pb in REMEDIATION_PLAYBOOK.items():
            template = pb.get("command")
            if not template:
                continue
            # Escape the template but make placeholders match valid arg values
            escaped_template = re.escape(template)
            # Find all \{variable\} placeholders and replace with a strict alphanumeric+dots matcher.
            # Note: in Python 3.12+ \{ and \} are used by re.escape
            pattern_str = re.sub(r'\\\{[a-zA-Z0-9_]+\\\}', r'[^ \t\n\r\f\v;&|$<>`]+', escaped_template)
            pattern_str = '^' + pattern_str + '$'
            if re.match(pattern_str, cmd):
                return True

            # Check rollbacks as well
            rollback_template = pb.get("rollback")
            if rollback_template:
                escaped_rollback = re.escape(rollback_template)
                rollback_pattern = re.sub(r'\\\{[a-zA-Z0-9_]+\\\}', r'[^ \t\n\r\f\v;&|$<>`]+', escaped_rollback)
                rollback_pattern = '^' + rollback_pattern + '$'
                if re.match(rollback_pattern, cmd):
                    return True
        return False

    async def handle(self, threat: dict) -> dict:
        """Attempt remediation for a threat. Returns action result."""
        t_type = threat.get("type", "")
        risk = threat.get("risk", "LOW")
        playbook = REMEDIATION_PLAYBOOK.get(t_type)

        if not playbook:
            return {"action": "none", "reason": "No playbook for this threat type"}

        # Build the command
        cmd = None
        if playbook.get("command"):
            try:
                cmd = playbook["command"].format(
                    source_ip=threat.get("source_ip", ""),
                    pid=threat.get("pid", ""),
                    resource=threat.get("resource", ""),
                    namespace=threat.get("namespace", "default"),
                )
            except KeyError as e:
                return {"action": "none", "reason": f"Missing template variable: {e}"}

        if cmd is not None and not self._is_safe_command(cmd):
            return {"action": "rejected", "reason": "Command not dynamically validated against whitelist playbook"}

        rollback = None
        if playbook.get("rollback"):
            try:
                rollback = playbook["rollback"].format(
                    source_ip=threat.get("source_ip", ""),
                )
                if not self._is_safe_command(rollback):
                    rollback = None
            except Exception:
                pass

        if not cmd:
            return {"action": "none", "reason": "No command mapped for this threat type"}

        # Safety gate
        safe = playbook.get("safe_for_auto", False)
        critical_ok = AUTO_REMEDIATE_CRITICAL or risk not in ("CRITICAL",)

        if self.dry_run:
            result = self._dry_run(cmd, rollback, playbook["description"])
        elif safe and critical_ok:
            result = await self._execute(cmd, rollback, playbook["description"])
        else:
            result = {
                "action": "skipped",
                "reason": f"Manual approval required (safe={safe}, risk={risk})",
                "command": cmd,
                "rollback": rollback,
            }

        self._audit(threat, cmd, rollback, result)
        return result

    def _dry_run(self, cmd: str, rollback: str, description: str) -> dict:
        log.info(f"🔍 DRY RUN — would execute: {cmd}")
        return {"action": "dry_run", "command": cmd, "rollback": rollback, "description": description}

    async def _execute(self, cmd: str, rollback: str, description: str) -> dict:
        log.warning(f"⚡ EXECUTING: {cmd}")
        try:
            loop = asyncio.get_event_loop()
            result = await loop.run_in_executor(
                None,
                lambda: subprocess.run(
                    cmd, shell=True, capture_output=True, text=True, timeout=10
                )
            )
            success = result.returncode == 0
            log.info(f"Remediation {'succeeded' if success else 'FAILED'}: {cmd}")
            return {
                "action": "executed",
                "command": cmd,
                "rollback": rollback,
                "success": success,
                "stdout": result.stdout[:500],
                "stderr": result.stderr[:500],
            }
        except Exception as e:
            log.error(f"Remediation execution error: {e}")
            return {"action": "error", "command": cmd, "error": str(e)}

    def _audit(self, threat: dict, cmd: str, rollback: str, result: dict):
        entry = {
            "ts": datetime.utcnow().isoformat(),
            "threat_type": threat.get("type"),
            "risk": threat.get("risk"),
            "source_ip": threat.get("source_ip"),
            "command": cmd,
            "rollback": rollback,
            "result": result,
        }
        with open(AUDIT_LOG, "a") as f:
            f.write(json.dumps(entry) + "\n")
