import os
import time
from abc import ABC, abstractmethod
from pathlib import Path
from config.config import get_scope_cache_dir, logger


class BaseRole(ABC):
    name: str = "Base Role"
    cache_subdir: str = ""
    memory_key: str = ""

    def __init__(self):
        self.stats = {}

    @abstractmethod
    def run(self, scope: str, memory, cache_dir: Path | None = None) -> list | dict:
        """
        Execute the role logic against the target scope.
        """
        pass

    def start_timing(self) -> float:
        self.start_time = time.time()
        logger.info(f"[+] Starting Role: {self.name}")
        return self.start_time

    def get_runtime(self) -> float:
        runtime = round(time.time() - getattr(self, "start_time", time.time()), 2)
        self.stats["runtime"] = runtime
        return runtime

    def create_directory(self, scope: str, subdir: str | None = None) -> Path:
        target_subdir = subdir or self.cache_subdir
        return get_scope_cache_dir(scope, target_subdir)

    def save_text(self, output_file: Path, lines: list[str]) -> Path:
        try:
            output_file.parent.mkdir(parents=True, exist_ok=True)
            # Atomic write: a crash mid-save cannot leave a truncated result file.
            tmp = output_file.with_name(f".{output_file.name}.tmp")
            tmp.write_text("\n".join(lines), encoding="utf-8")
            os.replace(tmp, output_file)
            logger.debug(f"[+] Saved {len(lines)} lines to {output_file}")
        except Exception as e:
            logger.error(f"[-] Error saving text to {output_file}: {e}")
        return output_file

    def update_memory(self, memory, section: str, key: str, values: list | str | set):
        try:
            memory.add(section, key, values)
            logger.debug(f"[+] Updated memory [{section}][{key}] with {len(values) if isinstance(values, (list, set)) else 1} items")
        except Exception as e:
            logger.error(f"[-] Error updating memory [{section}][{key}]: {e}")

    def log_summary(self, count: int, output_file: Path | None = None):
        runtime = self.get_runtime()
        logger.info(f"[+] Finished {self.name} in {runtime}s: {count} unique items found.")
        if output_file:
            logger.info(f"[+] Saved: {output_file}")
