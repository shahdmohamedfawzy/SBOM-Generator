import json
import uuid
from datetime import datetime, timezone
from lxml import etree
from models import Package, DependencyNode, Vulnerability

CYCLONEDX_SCHEMA_VERSION = "1.7"
# XML namespace required by the CycloneDX specification
CYCLONEDX_XMLNS = "http://cyclonedx.org/schema/bom/1.7"

def _make_purl(package: Package) -> str:
    """
    Generates a Package URL (PURL) for a package.
    PURLs are standardized identifiers used in SBOMs
    to uniquely identify software packages.
    """
    # handling python packages from PyPI
    if package.ecosystem == "pypi":
        return f"pkg:pypi/{package.name.lower()}@{package.version}"
    # handling maven packages using groupId:artifactId format
    elif package.ecosystem == "maven":
        parts = package.name.split(":")
        if len(parts) == 2:
            return f"pkg:maven/{parts[0]}/{parts[1]}@{package.version}"
    # fallback for unsupported ecosystems
    return f"pkg:generic/{package.name}@{package.version}"

def _make_component(package: Package) -> dict:
    """
    Converts a Package object into a CycloneDX component dictionary.
    Each package becomes a component inside the SBOM.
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
    # add SHA-256 checksum for package integrity validation
    if package.checksum_sha256:
        component["hashes"] = [{"alg": "SHA-256", "content": package.checksum_sha256}]
    # add external reference
    if package.download_url:
        component["externalReferences"] = [
            {"type": "distribution", "url": package.download_url}
        ]
    return component

def _make_dependencies(node: DependencyNode, seen=None) -> list:
    """
    Recursively builds the dependency relationships for the SBOM.
    The 'seen' set is used to avoid processing the same dependency
    multiple times and prevents infinite recursion in cyclic graphs.
    """
    if seen is None:
        seen = set()
    result = []
    # generate the PURL reference for the current package
    purl = _make_purl(node.package)
    # Skip already processed packages
    if purl in seen:
        return result
    seen.add(purl)
    # create dependency entry listing all child dependencies
    dep_entry = {
        "ref": purl,
        "dependsOn": [_make_purl(child.package) for child in node.dependencies]
    }
    result.append(dep_entry)

    for child in node.dependencies:
        result.extend(_make_dependencies(child, seen))
    return result

def generate_json(packages: list, root: DependencyNode,
                  vulnerabilities: list, output_path: str):
    """
    Generates a CycloneDX SBOM in JSON format.
    """
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": CYCLONEDX_SCHEMA_VERSION,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        # metadata describing when and how the SBOM was generated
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
        # generate dependency relationships
        "dependencies": _make_dependencies(root),
        # add vulnerability information if available
        "vulnerabilities": [
            {
                "id": v.cve_id,
                # vulnerability source 
                "source": {"name": v.source},
                # severity and CVSS scoring details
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
                # package affected by the vulnerability
                "affects": [
                    {
                        "ref": _make_purl(
                            next(
                                (p for p in packages if p.name == v.package_name),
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
    # Save the SBOM as a formatted JSON file
    with open(output_path, "w") as f:
        json.dump(bom, f, indent=2)
    print(f"CycloneDX JSON saved to {output_path}")

def generate_xml(packages: list, root: DependencyNode,
                 vulnerabilities: list, output_path: str):
    """
    Generates a CycloneDX SBOM in XML format.
    """
    # Create the root XML element with namespace mapping
    nsmap = {None: CYCLONEDX_XMLNS}
    bom_el = etree.Element("bom", nsmap=nsmap)
    bom_el.set("version", "1")
    bom_el.set("serialNumber", f"urn:uuid:{uuid.uuid4()}")

    # metadata
    metadata_el = etree.SubElement(bom_el, "metadata")
    # Timestamp showing when the SBOM was generated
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
        # Skip artificial root node
        if p.name == "root":
            continue
        comp = etree.SubElement(components_el, "component", type="library")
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
            h = etree.SubElement(hashes_el, "hash", alg="SHA-256")
            h.text = p.checksum_sha256
        # external download reference
        if p.download_url:
            refs_el = etree.SubElement(comp, "externalReferences")
            ref_el = etree.SubElement(refs_el, "reference", type="distribution")
            etree.SubElement(ref_el, "url").text = p.download_url

    # dependencies
    deps_el = etree.SubElement(bom_el, "dependencies")
    # generate dependency relationships
    dep_entries = _make_dependencies(root)
    for entry in dep_entries:
        dep_el = etree.SubElement(deps_el, "dependency", ref=entry["ref"])
        for dep_ref in entry.get("dependsOn", []):
            etree.SubElement(dep_el, "dependency", ref=dep_ref)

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
            etree.SubElement(source_el, "name").text = v.source or ""
            # Severity rating information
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

    # Create and save the XML document
    tree = etree.ElementTree(bom_el)
    tree.write(
        output_path,
        pretty_print=True,
        xml_declaration=True,
        encoding="UTF-8"
    )

    print(f"CycloneDX XML saved to {output_path}")