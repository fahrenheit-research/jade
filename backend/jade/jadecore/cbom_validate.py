"""Validate a CBOM against the official CycloneDX 1.6 JSON schema (bench/schema/, downloaded from
https://github.com/CycloneDX/specification/tree/master/schema, Apache-2.0)."""
import json
import os
from jsonschema import Draft7Validator
from referencing import Registry, Resource

H = os.path.join(os.path.dirname(os.path.abspath(__file__)), "schema")
_V = None


def validator():
    global _V
    if _V is None:
        docs = {f: json.load(open(os.path.join(H, f))) for f in ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json")}
        reg = Registry()
        for f, d in docs.items():
            r = Resource.from_contents(d, default_specification=__import__("referencing.jsonschema", fromlist=["DRAFT7"]).DRAFT7)
            reg = reg.with_resource(f, r)
            if "$id" in d:
                reg = reg.with_resource(d["$id"], r)
        _V = Draft7Validator(docs["bom-1.6.schema.json"], registry=reg)
    return _V


def validate(bom):
    """Returns (ok, first_error_message). Also requires specVersion 1.6 and at least one cryptographic-asset with cryptoProperties.assetType."""
    if not isinstance(bom, dict):
        return False, "not a JSON object"
    errs = sorted(validator().iter_errors(bom), key=lambda e: list(e.path))
    if errs:
        return False, f"{list(errs[0].path)}: {errs[0].message[:200]}"
    if bom.get("specVersion") != "1.6":
        return False, "specVersion is not 1.6"
    comps = [c for c in bom.get("components", []) if c.get("type") == "cryptographic-asset"]
    if not comps or not all("assetType" in (c.get("cryptoProperties") or {}) for c in comps):
        return False, "no cryptographic-asset components with cryptoProperties.assetType"
    return True, None
