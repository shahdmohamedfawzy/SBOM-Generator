"""
license_utils.py — License detection, SPDX mapping, and compliance flagging.

Responsible for three things:
  1. Mapping raw license strings to official SPDX identifiers
  2. Detecting licenses from local files (LICENSE, COPYING, SPDX headers)
  3. Flagging packages with missing, copyleft, or problematic licenses
"""

import os
import re

# Maps common license strings (lowercase) to their official SPDX identifiers.
# This handles the messy reality that PyPI/Maven packages use inconsistent
# license strings like "Apache 2.0", "apache-2.0", "Apache Software License" etc.
SPDX_MAP = {
    "mit": "MIT",
    "apache 2.0": "Apache-2.0",
    "apache-2.0": "Apache-2.0",
    "apache software license": "Apache-2.0",
    "bsd": "BSD-2-Clause",
    "bsd-2-clause": "BSD-2-Clause",
    "bsd-3-clause": "BSD-3-Clause",
    "bsd 3-clause": "BSD-3-Clause",
    "gpl": "GPL-2.0-only",
    "gpl-2.0": "GPL-2.0-only",
    "gpl-3.0": "GPL-3.0-only",
    "gnu general public license v2": "GPL-2.0-only",
    "gnu general public license v3": "GPL-3.0-only",
    "lgpl": "LGPL-2.1-only",
    "lgpl-2.1": "LGPL-2.1-only",
    "lgpl-3.0": "LGPL-3.0-only",
    "mpl-2.0": "MPL-2.0",
    "mozilla public license 2.0": "MPL-2.0",
    "isc": "ISC",
    "cc0": "CC0-1.0",
    "cc0-1.0": "CC0-1.0",
    "unlicense": "Unlicense",
    "public domain": "CC0-1.0",
    "psf": "PSF-2.0",
    "python software foundation": "PSF-2.0",
    "artistic": "Artistic-2.0",
    "cddl": "CDDL-1.0",
    "epl": "EPL-1.0",
    "epl-2.0": "EPL-2.0",
    "agpl-3.0": "AGPL-3.0-only",
    "gnu affero general public license v3": "AGPL-3.0-only",
}

# Copyleft licenses that restrict how software can be used in proprietary products.
# These must be flagged so teams can review before shipping.
COPYLEFT_LICENSES = {
    "GPL-2.0-only", "GPL-2.0-or-later",
    "GPL-3.0-only", "GPL-3.0-or-later",
    "LGPL-2.1-only", "LGPL-2.1-or-later",
    "LGPL-3.0-only", "LGPL-3.0-or-later",
    "AGPL-3.0-only", "AGPL-3.0-or-later",
    "MPL-2.0", "CDDL-1.0", "EPL-1.0", "EPL-2.0",
}

# Licenses with commercial use restrictions — less common but worth flagging.
PROBLEMATIC_LICENSES = {
    "BUSL-1.1",       # Business Source License — restricts commercial use for a time period
    "SSPL-1.0",       # Server Side Public License — requires open-sourcing the entire stack
    "Commons-Clause", # Addendum that prohibits selling the software
}


def map_to_spdx(license_str: str) -> str:
    """
    Convert a raw license string to its official SPDX identifier.

    Tries exact match first, then partial match, then checks if the
    string already looks like a valid SPDX ID. Falls back to a
    LicenseRef- prefixed custom identifier if nothing matches.
    """
    if not license_str:
        return "NOASSERTION"

    normalized = license_str.strip().lower()

    # try exact match against our known mappings
    if normalized in SPDX_MAP:
        return SPDX_MAP[normalized]

    # try partial match — handles strings like "Apache Software License, Version 2.0"
    for key, spdx_id in SPDX_MAP.items():
        if key in normalized or normalized in key:
            return spdx_id

    # if it already looks like a valid SPDX ID (e.g. "MIT", "Apache-2.0"), use it as-is
    if re.match(r'^[A-Z][A-Za-z0-9\-\.]+$', license_str.strip()):
        return license_str.strip()

    # unknown format — wrap it in LicenseRef- so SBOM validators don't reject it
    return "LicenseRef-" + license_str.strip().replace(" ", "-")


def detect_license_from_files(directory: str) -> str:
    """
    Scan a project directory for license files and extract the license type.

    Checks standard license filenames first, then falls back to looking
    for SPDX-License-Identifier headers in source files.
    Returns an SPDX identifier string, or None if nothing is found.
    """
    license_filenames = [
        "LICENSE", "LICENSE.txt", "LICENSE.md",
        "LICENSE.rst", "COPYING", "COPYING.txt",
        "COPYING.md", "LICENCE", "LICENCE.txt"
    ]

    # check each standard license file location
    for fname in license_filenames:
        fpath = os.path.join(directory, fname)
        if os.path.exists(fpath):
            try:
                with open(fpath, errors="ignore") as f:
                    # only read the first 2000 chars — license text is always at the top
                    content = f.read(2000).lower()
                    detected = _detect_license_from_text(content)
                    if detected:
                        return map_to_spdx(detected)
            except Exception:
                pass

    # no license file found — check for SPDX headers in source files
    # many modern projects embed: "SPDX-License-Identifier: MIT" at the top
    for fname in os.listdir(directory):
        if fname.endswith((".py", ".java", ".js", ".ts")):
            fpath = os.path.join(directory, fname)
            try:
                with open(fpath, errors="ignore") as f:
                    for i, line in enumerate(f):
                        if i > 10:
                            break  # headers are always in the first few lines
                        m = re.search(r'SPDX-License-Identifier:\s*(.+)', line)
                        if m:
                            return map_to_spdx(m.group(1).strip())
            except Exception:
                pass

    return None


def _detect_license_from_text(content: str) -> str:
    """
    Identify a license type from the body text of a license file.
    Uses keyword patterns that are unique to each license family.
    """
    if "mit license" in content or "permission is hereby granted" in content:
        return "MIT"
    if "apache license" in content and "2.0" in content:
        return "Apache-2.0"
    if "gnu general public license" in content:
        if "version 3" in content:
            return "GPL-3.0"
        return "GPL-2.0"
    if "gnu lesser general public license" in content:
        return "LGPL-2.1"
    if "gnu affero" in content:
        return "AGPL-3.0"
    if "bsd" in content:
        if "3" in content:
            return "BSD-3-Clause"
        return "BSD-2-Clause"
    if "isc license" in content:
        return "ISC"
    if "mozilla public license" in content:
        return "MPL-2.0"
    if "creative commons" in content and "cc0" in content:
        return "CC0-1.0"
    if "unlicense" in content:
        return "Unlicense"
    if "python software foundation" in content:
        return "PSF-2.0"
    return None


def flag_license_issues(packages: list) -> list:
    """
    Check all packages for license compliance issues.

    Returns a list of warning dictionaries, each containing:
      - package, version: what package has the issue
      - issue: MISSING_LICENSE, COPYLEFT_LICENSE, or PROBLEMATIC_LICENSE
      - message: human-readable description of the issue
    """
    warnings = []

    for pkg in packages:
        license_id = pkg.license

        # no license info at all — could be a legal risk
        if not license_id or license_id in ("NOASSERTION", "UNKNOWN", ""):
            warnings.append({
                "package": pkg.name,
                "version": pkg.version,
                "issue": "MISSING_LICENSE",
                "message": f"{pkg.name}@{pkg.version} has no license information"
            })
            continue

        # normalize to SPDX and update the package in place
        spdx_id = map_to_spdx(license_id)
        pkg.license = spdx_id

        # copyleft licenses restrict use in closed-source commercial products
        if spdx_id in COPYLEFT_LICENSES:
            warnings.append({
                "package": pkg.name,
                "version": pkg.version,
                "issue": "COPYLEFT_LICENSE",
                "message": f"{pkg.name}@{pkg.version} uses copyleft license {spdx_id} — review before use in proprietary projects"
            })

        # problematic licenses have unusual commercial or distribution restrictions
        if spdx_id in PROBLEMATIC_LICENSES:
            warnings.append({
                "package": pkg.name,
                "version": pkg.version,
                "issue": "PROBLEMATIC_LICENSE",
                "message": f"{pkg.name}@{pkg.version} uses potentially problematic license {spdx_id}"
            })

    return warnings