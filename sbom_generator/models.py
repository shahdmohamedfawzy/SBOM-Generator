"""
models.py — Shared data structures used across the entire SBOM generator.
Every parser, scanner, and generator works with these types to keep
the codebase consistent regardless of ecosystem (Python or Java).
"""

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Package:
    """A single software dependency discovered in a project."""
    name: str                              # e.g. "requests" or "org.springframework:spring-core"
    version: str                           # resolved version e.g. "2.28.2"
    ecosystem: str                         # "pypi" or "maven"
    license: Optional[str] = None          # SPDX identifier e.g. "MIT", "Apache-2.0"
    checksum_sha256: Optional[str] = None  # SHA-256 hash for integrity verification
    download_url: Optional[str] = None     # where to download this exact version
    homepage: Optional[str] = None         # project homepage or repository URL
    maintainer: Optional[str] = None       # author or maintainer name
    is_direct: bool = True                 # False if pulled in transitively


@dataclass
class DependencyNode:
    """A node in the dependency tree — wraps a Package and tracks its children."""
    package: Package
    dependencies: list = field(default_factory=list)  # child DependencyNode objects
    depth: int = 0                                     # 1 = direct, 2+ = transitive


@dataclass
class Vulnerability:
    """A known CVE security issue affecting a specific package version."""
    cve_id: str                            # e.g. "CVE-2021-44228" or "GHSA-xxxx"
    severity: str                          # CRITICAL, HIGH, MEDIUM, LOW, NONE, UNKNOWN
    package_name: str
    package_version: str
    cvss_score: Optional[float] = None     # 0.0–10.0, higher = more severe
    affected_versions: Optional[str] = None
    fix_version: Optional[str] = None      # upgrade to this version to resolve
    description: Optional[str] = None
    source: Optional[str] = None           # "NVD" or "OSV"