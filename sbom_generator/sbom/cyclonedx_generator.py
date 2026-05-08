import json
import uuid
from datetime import datetime, timezone
from lxml import etree
from models import Package, DependencyNode, Vulnerability
import os

CYCLONEDX_SCHEMA_VERSION = "1.7"
CYCLONEDX_XMLNS = "http://cyclonedx.org/schema/bom/1.7"


def _make_purl(package: Package) -> str:
    if package.ecosystem == "pypi":
        return f"pkg:pypi/{package.name.lower()}@{package.version}"
    elif package.ecosystem == "maven":
        parts = package.name.split(":")
        if len(parts) == 2:
            return f"pkg:maven/{parts[0]}/{parts[1]}@{package.version}"
    return f"pkg:generic/{package.name}@{package.version}"


def _make_component(package: Package) -> dict:
    component = {
        "type": "library",
        "name": package.name,
        "version": package.version,
        "purl": _make_purl(package),
    }
    if package.license:
        component["licenses"] = [{"license": {"name": package.license}}]
    if package.checksum_sha256:
        component["hashes"] = [{"alg": "SHA-256", "content": package.checksum_sha256}]
    if package.download_url:
        component["externalReferences"] = [
            {"type": "distribution", "url": package.download_url}
        ]
    return component


def _make_dependencies(node: DependencyNode, seen=None) -> list:
    if seen is None:
        seen = set()
    result = []
    purl = _make_purl(node.package)
    if purl in seen:
        return result
    seen.add(purl)
    dep_entry = {
        "ref": purl,
        # deduplicate dependsOn list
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
    Generate a flat dependency list — all components listed at the same level
    without nesting. Each component simply lists what it depends on by purl.
    """
    result = []
    seen = set()
    for p in packages:
        if p.name == "root":
            continue
        purl = _make_purl(p)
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
    Generate CycloneDX 1.7 SBOM in JSON format.
    flat=False → hierarchical dependency tree (default)
    flat=True  → flat list of all components
    """
    if flat:
        deps = _make_flat_dependencies(packages)
    else:
        deps = _make_dependencies(root)

    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": CYCLONEDX_SCHEMA_VERSION,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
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
        "components": [
            _make_component(p) for p in packages if p.name != "root"
        ],
        "dependencies": deps,
        "vulnerabilities": [
            {
                "id": v.cve_id,
                "source": {"name": v.source},
                "ratings": [
                    {
                        "severity": v.severity.lower(),
                        "score": v.cvss_score
                    }
                ],
                "description": v.description,
                "recommendation": f"Upgrade to version {v.fix_version}" if v.fix_version else "No fix available yet. Monitor for updates.",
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

    with open(output_path, "w") as f:
        json.dump(bom, f, indent=2)
    print(f"CycloneDX JSON saved to {output_path}")

    # validate after generation
    is_valid, errors = validate_sbom_json(output_path)
    if is_valid:
        print(f"CycloneDX JSON validation passed ✓")
    else:
        print(f"CycloneDX JSON validation warnings:")
        for err in errors[:5]:
            print(f"  - {err}")

            
def generate_xml(packages: list, root: DependencyNode,
                 vulnerabilities: list, output_path: str):
    nsmap = {None: CYCLONEDX_XMLNS}
    bom_el = etree.Element("bom", nsmap=nsmap)
    bom_el.set("version", "1")
    bom_el.set("serialNumber", f"urn:uuid:{uuid.uuid4()}")

    # metadata
    metadata_el = etree.SubElement(bom_el, "metadata")
    ts = etree.SubElement(metadata_el, "timestamp")
    ts.text = datetime.now(timezone.utc).isoformat()
    tools_el = etree.SubElement(metadata_el, "tools")
    tool_el = etree.SubElement(tools_el, "tool")
    etree.SubElement(tool_el, "vendor").text = "SBOM Generator"
    etree.SubElement(tool_el, "name").text = "sbom-generator"
    etree.SubElement(tool_el, "version").text = "1.0.0"

    # components
    components_el = etree.SubElement(bom_el, "components")
    for p in packages:
        if p.name == "root":
            continue
        comp = etree.SubElement(components_el, "component", type="library")
        etree.SubElement(comp, "name").text = p.name
        etree.SubElement(comp, "version").text = p.version
        etree.SubElement(comp, "purl").text = _make_purl(p)
        if p.license:
            lic_el = etree.SubElement(comp, "licenses")
            l_el = etree.SubElement(lic_el, "license")
            etree.SubElement(l_el, "name").text = p.license
        if p.checksum_sha256:
            hashes_el = etree.SubElement(comp, "hashes")
            h = etree.SubElement(hashes_el, "hash", alg="SHA-256")
            h.text = p.checksum_sha256
        if p.download_url:
            refs_el = etree.SubElement(comp, "externalReferences")
            ref_el = etree.SubElement(refs_el, "reference", type="distribution")
            etree.SubElement(ref_el, "url").text = p.download_url

    # dependencies
    deps_el = etree.SubElement(bom_el, "dependencies")
    dep_entries = _make_dependencies(root)
    for entry in dep_entries:
        dep_el = etree.SubElement(deps_el, "dependency", ref=entry["ref"])
        for dep_ref in entry.get("dependsOn", []):
            etree.SubElement(dep_el, "dependency", ref=dep_ref)

    # vulnerabilities
    if vulnerabilities:
        vulns_el = etree.SubElement(bom_el, "vulnerabilities")
        for v in vulnerabilities:
            vuln_el = etree.SubElement(vulns_el, "vulnerability", id=v.cve_id)
            source_el = etree.SubElement(vuln_el, "source")
            etree.SubElement(source_el, "name").text = v.source or ""
            ratings_el = etree.SubElement(vuln_el, "ratings")
            rating_el = etree.SubElement(ratings_el, "rating")
            etree.SubElement(rating_el, "severity").text = v.severity.lower()
            if v.cvss_score:
                etree.SubElement(rating_el, "score").text = str(v.cvss_score)
            etree.SubElement(vuln_el, "description").text = v.description or ""
            rec = f"Upgrade to version {v.fix_version}" if v.fix_version else "No fix available yet."
            etree.SubElement(vuln_el, "recommendation").text = rec

    tree = etree.ElementTree(bom_el)
    tree.write(output_path, pretty_print=True,
               xml_declaration=True, encoding="UTF-8")
    print(f"CycloneDX XML saved to {output_path}")




def validate_sbom_json(json_path: str) -> tuple:
    """
    Validate a CycloneDX JSON SBOM against the official CycloneDX 1.7 schema.
    Returns (is_valid: bool, errors: list)
    """
    import jsonschema
    import urllib.request

    SCHEMA_URL = "https://raw.githubusercontent.com/CycloneDX/specification/master/schema/bom-1.7.schema.json"
    SCHEMA_CACHE = os.path.join(os.path.dirname(__file__), "cyclonedx_1.7_schema.json")

    # download schema if not cached
    if not os.path.exists(SCHEMA_CACHE):
        try:
            print("Downloading CycloneDX 1.7 schema...")
            urllib.request.urlretrieve(SCHEMA_URL, SCHEMA_CACHE)
            print("Schema downloaded.")
        except Exception as e:
            return False, [f"Could not download schema: {e}"]

    # load schema
    try:
        with open(SCHEMA_CACHE) as f:
            schema = json.load(f)
    except Exception as e:
        return False, [f"Could not load schema: {e}"]

    # load generated SBOM
    try:
        with open(json_path) as f:
            sbom = json.load(f)
    except Exception as e:
        return False, [f"Could not load SBOM: {e}"]

    # validate
    validator = jsonschema.Draft7Validator(schema)
    errors = list(validator.iter_errors(sbom))

    if not errors:
        return True, []
    else:
        error_messages = [f"{e.json_path}: {e.message}" for e in errors]
        return False, error_messages