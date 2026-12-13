from pathlib import Path
from config.config import get_scope_cache_dir, logger, clean_scope
from core.memory import Memory
from roles.recon.javascript_download import JavascriptDownloadRole
from roles.recon.javascript_analysis import JavascriptAnalysisRole
from roles.recon.secrets import SecretScanRole


class JavascriptAgent:
    """
    Orchestrates the JavaScript intelligence subsystem across download, offline analysis, and full pipeline execution.
    """
    name = "JavaScript Agent"

    def __init__(self, scope: str):
        self.scope = clean_scope(scope)
        self.memory = Memory(self.scope)
        self.cache_dir = get_scope_cache_dir(self.scope)

    def download(self, thread_count: int = 10, timeout: int = 15, retries: int = 2) -> list[dict]:
        logger.info(f"[+] Starting {self.name}: Download mode on scope {self.scope}")
        role = JavascriptDownloadRole()
        return role.run(
            scope=self.scope,
            memory=self.memory,
            cache_dir=self.cache_dir,
            thread_count=thread_count,
            timeout=timeout,
            retries=retries,
        )

    def analyze(self) -> dict:
        logger.info(f"[+] Starting {self.name}: Analyze mode on scope {self.scope}")
        secret_role = SecretScanRole()
        secrets = secret_role.run(
            scope=self.scope, memory=self.memory, cache_dir=self.cache_dir
        )
        role = JavascriptAnalysisRole()
        analysis = role.run(
            scope=self.scope, memory=self.memory, cache_dir=self.cache_dir
        )
        return {"secrets": secrets, "analysis": analysis}

    def pipeline(self, thread_count: int = 10, timeout: int = 15, retries: int = 2) -> dict:
        logger.info(f"[+] Starting {self.name}: Full Pipeline mode on scope {self.scope}")
        self.download(thread_count=thread_count, timeout=timeout, retries=retries)
        return self.analyze()
