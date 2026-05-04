from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Package:
    name: str
    version: str
    ecosystem: str                    # "pypi" or "maven"
    license: Optional[str] = None
    checksum_sha256: Optional[str] = None
    download_url: Optional[str] = None
    homepage: Optional[str] = None
    maintainer: Optional[str] = None
    is_direct: bool = True


@dataclass
class DependencyNode:
    package: Package
    dependencies: list = field(default_factory=list)
    depth: int = 0


@dataclass
class Vulnerability:
    cve_id: str
    severity: str                     # CRITICAL, HIGH, MEDIUM, LOW, NONE
    package_name: str
    package_version: str
    cvss_score: Optional[float] = None
    affected_versions: Optional[str] = None
    fix_version: Optional[str] = None
    description: Optional[str] = None
    source: Optional[str] = None      # "NVD" or "OSV"