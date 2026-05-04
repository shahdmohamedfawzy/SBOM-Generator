import os
import re

# SPDX identifier mapping — maps common license strings to official SPDX IDs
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

# Copyleft licenses that must be flagged
COPYLEFT_LICENSES = {
    "GPL-2.0-only", "GPL-2.0-or-later",
    "GPL-3.0-only", "GPL-3.0-or-later",
    "LGPL-2.1-only", "LGPL-2.1-or-later",
    "LGPL-3.0-only", "LGPL-3.0-or-later",
    "AGPL-3.0-only", "AGPL-3.0-or-later",
    "MPL-2.0", "CDDL-1.0", "EPL-1.0", "EPL-2.0",
}

# Problematic licenses
PROBLEMATIC_LICENSES = {
    "BUSL-1.1",   # Business Source License
    "SSPL-1.0",   # Server Side Public License
    "Commons-Clause",
}


def map_to_spdx(license_str: str) -> str:
    """Map a license string to its official SPDX identifier."""
    if not license_str:
        return "NOASSERTION"

    normalized = license_str.strip().lower()

    # direct match
    if normalized in SPDX_MAP:
        return SPDX_MAP[normalized]

    # partial match
    for key, spdx_id in SPDX_MAP.items():
        if key in normalized or normalized in key:
            return spdx_id

    # if it already looks like an SPDX ID return as-is
    if re.match(r'^[A-Z][A-Za-z0-9\-\.]+$', license_str.strip()):
        return license_str.strip()

    return "LicenseRef-" + license_str.strip().replace(" ", "-")


def detect_license_from_files(directory: str) -> str:
    """
    Scan the project directory for license files and extract the license.
    Checks: LICENSE, LICENSE.txt, LICENSE.md, COPYING, COPYING.txt
    Also checks for SPDX headers in source files.
    """
    license_filenames = [
        "LICENSE", "LICENSE.txt", "LICENSE.md",
        "LICENSE.rst", "COPYING", "COPYING.txt",
        "COPYING.md", "LICENCE", "LICENCE.txt"
    ]

    for fname in license_filenames:
        fpath = os.path.join(directory, fname)
        if os.path.exists(fpath):
            try:
                with open(fpath, errors="ignore") as f:
                    content = f.read(2000).lower()
                    detected = _detect_license_from_text(content)
                    if detected:
                        return map_to_spdx(detected)
            except Exception:
                pass

    # check SPDX headers in source files
    for fname in os.listdir(directory):
        if fname.endswith((".py", ".java", ".js", ".ts")):
            fpath = os.path.join(directory, fname)
            try:
                with open(fpath, errors="ignore") as f:
                    for i, line in enumerate(f):
                        if i > 10:
                            break
                        m = re.search(r'SPDX-License-Identifier:\s*(.+)', line)
                        if m:
                            return map_to_spdx(m.group(1).strip())
            except Exception:
                pass

    return None


def _detect_license_from_text(content: str) -> str:
    """Detect license type from license file content."""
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
    Check all packages for license issues.
    Returns a list of warning dicts.
    """
    warnings = []

    for pkg in packages:
        license_id = pkg.license

        # missing license
        if not license_id or license_id in ("NOASSERTION", "UNKNOWN", ""):
            warnings.append({
                "package": pkg.name,
                "version": pkg.version,
                "issue": "MISSING_LICENSE",
                "message": f"{pkg.name}@{pkg.version} has no license information"
            })
            continue

        # map to SPDX
        spdx_id = map_to_spdx(license_id)
        pkg.license = spdx_id

        # copyleft flag
        if spdx_id in COPYLEFT_LICENSES:
            warnings.append({
                "package": pkg.name,
                "version": pkg.version,
                "issue": "COPYLEFT_LICENSE",
                "message": f"{pkg.name}@{pkg.version} uses copyleft license {spdx_id} — review before use in proprietary projects"
            })

        # problematic flag
        if spdx_id in PROBLEMATIC_LICENSES:
            warnings.append({
                "package": pkg.name,
                "version": pkg.version,
                "issue": "PROBLEMATIC_LICENSE",
                "message": f"{pkg.name}@{pkg.version} uses potentially problematic license {spdx_id}"
            })

    return warnings