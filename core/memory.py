import json
import os
import tempfile
from pathlib import Path
from config.config import MEMORY_DIR, logger, clean_scope


class Memory:

    def __init__(self, scope: str):
        self.scope = clean_scope(scope)
        self.file = MEMORY_DIR / f"{self.scope}.json"

        if self.file.exists():
            try:
                with open(self.file, encoding="utf-8") as f:
                    self.memory = json.load(f)
            except Exception as e:
                logger.error(f"[-] Failed to load memory file {self.file}: {e}")
                self._init_schema()
        else:
            self._init_schema()

        # Ensure schema completeness even if loaded from older file
        self._ensure_schema()

    def _init_schema(self):
        self.memory = {
            "scope": self.scope,
            "recon": {
                "assets": [],
                "resolved": [],
                "ports": [],
                "live_hosts": [],
                "history_urls": [],
                "passive_urls": [],
                "active_urls": [],
                "browser_urls": [],
                "javascript": {
                    "urls": [],
                    "files": [],
                    "manifest": "manifest.json",
                },
                "api": [],
                "graphql": [],
                "secrets": [],
                "endpoints": [],
                "technologies": [],
                "screenshots": [],
                "priority": [],
                "wordlist": [],
                "content_urls": [],
                "parameters": [],
                "hunt_vulns": [],
                "takeovers": [],
                "asn": [],
                "origin_ips": [],
                "cloud": [],
                "clusters": [],
            },
            "analysis": {
                "technologies": [],
                "frameworks": [],
                "findings": [],
                "interesting_files": [],
                "questions": [],
                "javascript": {
                    "metadata": {},
                    "frameworks": [],
                    "endpoints": [],
                    "routes": [],
                    "parameters": [],
                    "imports": [],
                    "graphql": [],
                    "websocket": [],
                    "technologies": [],
                    "strings": [],
                    "secrets": [],
                    "analysis": {},
                },
            },
            "ai": {
                "thoughts": [],
                "decisions": [],
                "next_action": "",
            },
            "reports": []
        }
        self.save()

    def _ensure_schema(self):
        modified = False
        default_recon = [
            "assets", "resolved", "ports", "live_hosts", "history_urls",
            "passive_urls", "active_urls", "browser_urls", "javascript",
            "api", "graphql", "secrets", "endpoints", "technologies",
            "screenshots", "priority", "wordlist", "content_urls", "parameters",
            "hunt_vulns", "takeovers", "asn", "origin_ips", "cloud", "clusters"
        ]
        if "recon" not in self.memory:
            self.memory["recon"] = {}
            modified = True
        legacy_potential = self.memory["recon"].get("potential_vulns")
        if isinstance(legacy_potential, list) and legacy_potential:
            current_hunt = self.memory["recon"].get("hunt_vulns")
            if not isinstance(current_hunt, list) or not current_hunt:
                self.memory["recon"]["hunt_vulns"] = list(legacy_potential)
        for key in default_recon:
            if key not in self.memory["recon"]:
                if key == "javascript":
                    self.memory["recon"][key] = {"urls": [], "files": [], "manifest": "manifest.json"}
                else:
                    self.memory["recon"][key] = []
                modified = True
            elif key == "javascript" and isinstance(self.memory["recon"][key], list):
                self.memory["recon"][key] = {"urls": self.memory["recon"][key], "files": [], "manifest": "manifest.json"}
                modified = True

        if "analysis" not in self.memory:
            self.memory["analysis"] = {}
            modified = True
        if "questions" not in self.memory["analysis"] or not isinstance(self.memory["analysis"]["questions"], list):
            self.memory["analysis"]["questions"] = []
            modified = True
        if "javascript" not in self.memory["analysis"] or not isinstance(self.memory["analysis"]["javascript"], dict):
            self.memory["analysis"]["javascript"] = {
                "metadata": {},
                "frameworks": [],
                "endpoints": [],
                "routes": [],
                "parameters": [],
                "imports": [],
                "graphql": [],
                "websocket": [],
                "technologies": [],
                "strings": [],
                "secrets": [],
                "analysis": {},
            }
            modified = True
        if modified and not self.file.exists():
            self.save()

    def save(self):
        try:
            self.file.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(
                prefix=f".{self.file.stem}.", suffix=".json", dir=str(self.file.parent)
            )
            tmp = Path(tmp_name)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(self.memory, f, separators=(",", ":"), default=str)
                os.replace(tmp, self.file)
            finally:
                if tmp.exists():
                    try:
                        tmp.unlink()
                    except OSError:
                        pass
        except Exception as e:
            logger.error(f"[-] Failed to save memory to {self.file}: {e}")

    def get(self) -> dict:
        return self.memory

    def section(self, name: str) -> dict | list:
        return self.memory.get(name, {})

    def add(self, section: str, key: str, values: list | str | set):
        if isinstance(values, str):
            values = [values]
        elif isinstance(values, set):
            values = list(values)

        if section not in self.memory:
            self.memory[section] = {}

        if key not in self.memory[section]:
            self.memory[section][key] = []

        if isinstance(self.memory[section][key], dict):
            if "urls" in self.memory[section][key]:
                current = set(self.memory[section][key]["urls"])
                current.update(values)
                self.memory[section][key]["urls"] = sorted(current)
                self.save()
            return

        current = set(self.memory[section][key])
        current.update(values)

        self.memory[section][key] = sorted(current)
        self.save()

    def set(self, section: str, key: str, value):
        if section not in self.memory:
            self.memory[section] = {}

        self.memory[section][key] = value
        self.save()

    def append(self, section: str, key: str, value):
        if section not in self.memory:
            self.memory[section] = {}

        if key not in self.memory[section]:
            self.memory[section][key] = []

        self.memory[section][key].append(value)
        self.save()