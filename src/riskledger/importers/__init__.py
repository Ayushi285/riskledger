"""Importers turn source files into Evidence records.

Each importer is pure: it reads one file and returns Evidence plus warnings. Mapping evidence
to assets and threats happens later in register.py, so a new source only needs a new importer.
"""

from dataclasses import dataclass, field


@dataclass(frozen=True)
class SourceInfo:
    """Where an input file came from, so every risk can link back to it."""

    name: str
    type: str
    file: str
    repo: str = ""
    commit: str = ""
    origin_path: str = ""
    produced_by: str = ""

    def url(self, path: str | None = None) -> str:
        if not self.repo:
            return self.file
        kind = "tree" if (path or self.origin_path).endswith("/") else "blob"
        return f"{self.repo}/{kind}/{self.commit}/{path or self.origin_path}"


@dataclass
class ImportResult:
    evidence: list = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    meta: dict = field(default_factory=dict)
