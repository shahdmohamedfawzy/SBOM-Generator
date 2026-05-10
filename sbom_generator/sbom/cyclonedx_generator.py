import json
import uuid
from datetime import datetime, timezone
from lxml import etree
from models import Package, DependencyNode, Vulnerability
import os

CYCLONEDX_SCHEMA_VERSION = "1.7"
# XML namespace required by the CycloneDX specification
CYCLONEDX_XMLNS = "http://cyclonedx.org/schema/bom/1.7"

def _make_purl(package: Package) -> str:
    """
    Generate a standardized Package URL (PURL)
    used to uniquely identify software packages.
    """
    # handle Python packages from PyPI
    if package.ecosystem == "pypi":
        return f"pkg:pypi/{package.name.lower()}@{package.version}"

    # handle Maven packages formatted as groupId:artifactId
    elif package.ecosystem == "maven":
        parts = package.name.split(":")
        if len(parts) == 2:
            return f"pkg:maven/{parts[0]}/{parts[1]}@{package.version}"

    # fallback for unsupported ecosystems
    return f"pkg:generic/{package.name}@{package.version}"

def _make_component(package: Package) -> dict:
    """
    Convert a Package object into a CycloneDX component entry.
    """
    component = {
        "type": "library",
        "name": package.name,
        "version": package.version,
        "purl": _make_purl(package),
    }
    # add license information
    if package.license:
        component["licenses"] = [{"license": {"name": package.license}}]
    # add SHA-256 hash for package integrity verification
    if package.checksum_sha256:
        component["hashes"] = [
            {
                "alg": "SHA-256",
                "content": package.checksum_sha256
            }
        ]
    # add external reference
    if package.download_url:
        component["externalReferences"] = [
            {
                "type": "distribution",
                "url": package.download_url
            }
        ]
    return component

def _make_dependencies(node: DependencyNode, seen=None) -> list:
    """
    Recursively build the dependency tree for the SBOM.

    The 'seen' set prevents duplicate processing and avoids
    infinite recursion in cyclic dependency graphs.
    """
    if seen is None:
        seen = set()
    result = []
    # generate the package reference
    purl = _make_purl(node.package)
    # Skip packages that were already processed
    if purl in seen:
        return result
    seen.add(purl)
    # create dependency entry for the current package
    dep_entry = {
        "ref": purl,
        # remove duplicate dependencies while preserving order
        "dependsOn": list(dict.fromkeys(
            [_make_purl(child.package) for child in node.dependencies]
        ))
    }
    result.append(dep_entry)
    for child in node.dependencies:
        result.extend(_make_dependencies(child, seen))
    return result

def _make_flat_dependencies(packages: list) -> list:
    """
    Generate a flat dependency structure.

    Instead of building a nested hierarchy,
    all components are listed independently.
    """
    result = []
    seen = set()
    for p in packages:
        # skip artificial root node
        if p.name == "root":
            continue
        purl = _make_purl(p)
        # prevent duplicate entries
        if purl not in seen:
            seen.add(purl)
            result.append({
                "ref": purl,
                "dependsOn": []
            })
    return result

def generate_json(packages: list, root: DependencyNode,
                  vulnerabilities: list, output_path: str,
                  flat: bool = False):
    """
    Generate a CycloneDX 1.7 SBOM in JSON format.
    flat=False:
        Generates a hierarchical dependency tree.
    flat=True:
        Generates a flat dependency structure.
    """
    # decide which dependency structure to generate
    if flat:
        deps = _make_flat_dependencies(packages)
    else:
        deps = _make_dependencies(root)
    # Main SBOM structure
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": CYCLONEDX_SCHEMA_VERSION,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,

        # metadata section
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [
                {
                    "vendor": "SBOM Generator",
                    "name": "sbom-generator",
                    "version": "1.0.0"
                }
            ],
        },
        # convert all packages into CycloneDX components
        "components": [
            _make_component(p) for p in packages if p.name != "root"
        ],

        # dependency graph
        "dependencies": deps,

        # vulnerability section
        "vulnerabilities": [
            {
                "id": v.cve_id,
                # vulnerability source
                "source": {"name": v.source},
                # severity and CVSS score
                "ratings": [
                    {
                        "severity": v.severity.lower(),
                        "score": v.cvss_score
                    }
                ],
                "description": v.description,
                # recommended fix
                "recommendation": (
                    f"Upgrade to version {v.fix_version}"
                    if v.fix_version
                    else "No fix available yet. Monitor for updates."
                ),
                # affected package reference
                "affects": [
                    {
                        "ref": _make_purl(
                            next(
                                (p for p in packages if p.name == v.package_name),

                                # Fallback package object if package not found
                                Package(
                                    name=v.package_name,
                                    version=v.package_version,
                                    ecosystem="pypi"
                                )
                            )
                        )
                    }
                ],
            }
            for v in vulnerabilities
        ]
    }
    # Save generated SBOM to disk
    with open(output_path, "w") as f:
        json.dump(bom, f, indent=2)
    print(f"CycloneDX JSON saved to {output_path}")
    # validate generated SBOM
    is_valid, errors = validate_sbom_json(output_path)
    if is_valid:
        print(f"CycloneDX JSON validation passed ✓")
    else:
        print(f"CycloneDX JSON validation warnings:")
        # print first few validation issues
        for err in errors[:5]:
            print(f"  - {err}")

def generate_xml(packages: list, root: DependencyNode,
                 vulnerabilities: list, output_path: str):
    """
    Generate a CycloneDX SBOM in XML format.
    """
    # Create XML root element with CycloneDX namespace
    nsmap = {None: CYCLONEDX_XMLNS}
    bom_el = etree.Element("bom", nsmap=nsmap)
    bom_el.set("version", "1")
    bom_el.set("serialNumber", f"urn:uuid:{uuid.uuid4()}")

    # metadata
    metadata_el = etree.SubElement(bom_el, "metadata")
    # Timestamp indicating generation time
    ts = etree.SubElement(metadata_el, "timestamp")
    ts.text = datetime.now(timezone.utc).isoformat()
    # Tool information
    tools_el = etree.SubElement(metadata_el, "tools")
    tool_el = etree.SubElement(tools_el, "tool")
    etree.SubElement(tool_el, "vendor").text = "SBOM Generator"
    etree.SubElement(tool_el, "name").text = "sbom-generator"
    etree.SubElement(tool_el, "version").text = "1.0.0"

    # components
    components_el = etree.SubElement(bom_el, "components")
    for p in packages:
        # Skip artificial root package
        if p.name == "root":
            continue
        comp = etree.SubElement(
            components_el,
            "component",
            type="library"
        )
        etree.SubElement(comp, "name").text = p.name
        etree.SubElement(comp, "version").text = p.version
        etree.SubElement(comp, "purl").text = _make_purl(p)
        # license information
        if p.license:
            lic_el = etree.SubElement(comp, "licenses")
            l_el = etree.SubElement(lic_el, "license")
            etree.SubElement(l_el, "name").text = p.license

        # checksum information
        if p.checksum_sha256:
            hashes_el = etree.SubElement(comp, "hashes")
            h = etree.SubElement(
                hashes_el,
                "hash",
                alg="SHA-256"
            )
            h.text = p.checksum_sha256

        # external download reference
        if p.download_url:
            refs_el = etree.SubElement(comp, "externalReferences")
            ref_el = etree.SubElement(
                refs_el,
                "reference",
                type="distribution"
            )
            etree.SubElement(ref_el, "url").text = p.download_url

    # dependencies 
    deps_el = etree.SubElement(bom_el, "dependencies")
    # generate dependency relationships
    dep_entries = _make_dependencies(root)
    for entry in dep_entries:
        dep_el = etree.SubElement(
            deps_el,
            "dependency",
            ref=entry["ref"]
        )
        for dep_ref in entry.get("dependsOn", []):
            etree.SubElement(
                dep_el,
                "dependency",
                ref=dep_ref
            )

    # vulnerabilities
    if vulnerabilities:
        vulns_el = etree.SubElement(bom_el, "vulnerabilities")
        for v in vulnerabilities:
            vuln_el = etree.SubElement(
                vulns_el,
                "vulnerability",
                id=v.cve_id
            )
            # Vulnerability source
            source_el = etree.SubElement(vuln_el, "source")
            etree.SubElement(
                source_el,
                "name"
            ).text = v.source or ""
            # severity information
            ratings_el = etree.SubElement(vuln_el, "ratings")
            rating_el = etree.SubElement(ratings_el, "rating")
            etree.SubElement(
                rating_el,
                "severity"
            ).text = v.severity.lower()
            # Add CVSS score
            if v.cvss_score:
                etree.SubElement(
                    rating_el,
                    "score"
                ).text = str(v.cvss_score)
            # Vulnerability description
            etree.SubElement(
                vuln_el,
                "description"
            ).text = v.description or ""
            # Recommended fix
            rec = (
                f"Upgrade to version {v.fix_version}"
                if v.fix_version
                else "No fix available yet."
            )
            etree.SubElement(
                vuln_el,
                "recommendation"
            ).text = rec

    # Create final XML tree
    tree = etree.ElementTree(bom_el)
    # Save XML file with formatting
    tree.write(
        output_path,
        pretty_print=True,
        xml_declaration=True,
        encoding="UTF-8"
    )
    print(f"CycloneDX XML saved to {output_path}")

def validate_sbom_json(json_path: str) -> tuple:
    """
    Validate a generated CycloneDX JSON SBOM
    against the official CycloneDX 1.7 schema.
    Returns:
        (is_valid: bool, errors: list)
    """
    import jsonschema
    import urllib.request

    # Official CycloneDX JSON schema URL
    SCHEMA_URL = (
        "https://raw.githubusercontent.com/"
        "CycloneDX/specification/master/schema/bom-1.7.schema.json"
    )
    # Local cached copy of the schema
    SCHEMA_CACHE = os.path.join(
        os.path.dirname(__file__),
        "cyclonedx_1.7_schema.json"
    )
    # Download schema only if it doesn't exist locally
    if not os.path.exists(SCHEMA_CACHE):
        try:
            print("Downloading CycloneDX 1.7 schema...")
            urllib.request.urlretrieve(
                SCHEMA_URL,
                SCHEMA_CACHE
            )
            print("Schema downloaded.")
        except Exception as e:
            return False, [f"Could not download schema: {e}"]

    # Load JSON schema file
    try:
        with open(SCHEMA_CACHE) as f:
            schema = json.load(f)
    except Exception as e:
        return False, [f"Could not load schema: {e}"]

    # Load generated SBOM JSON
    try:
        with open(json_path) as f:
            sbom = json.load(f)
    except Exception as e:
        return False, [f"Could not load SBOM: {e}"]

    # Validate using JSON Schema Draft 7
    validator = jsonschema.Draft7Validator(schema)
    errors = list(validator.iter_errors(sbom))
    # No validation issues found
    if not errors:
        return True, []
    else:
        # Format validation errors into readable messages
        error_messages = [
            f"{e.json_path}: {e.message}"
            for e in errors
        ]

        return False, error_messages