#!/usr/bin/env python3
"""Convert an OpenAPI 3.1 (JSON-formatted) spec on stdin to OpenAPI 2.0 JSON on stdout."""

import json
import sys
from urllib.parse import urlparse

HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch")

# Top-level, components, and operation keys that have an OAS 2.0 equivalent. Anything else would be
# silently lost, so the converter rejects it instead.
TOP_LEVEL_KEYS = {
    "openapi",
    "info",
    "servers",
    "paths",
    "components",
    "security",
    "tags",
    "externalDocs",
}
COMPONENT_KEYS = {"schemas", "parameters", "responses", "securitySchemes"}
OPERATION_KEYS = {
    "tags",
    "summary",
    "description",
    "externalDocs",
    "operationId",
    "parameters",
    "requestBody",
    "responses",
    "deprecated",
    "security",
}

REF_PREFIX_MAP = (
    ("#/components/schemas/", "#/definitions/"),
    ("#/components/parameters/", "#/parameters/"),
    ("#/components/responses/", "#/responses/"),
)

# Schema keywords introduced in OpenAPI 3.x / JSON Schema 2020-12 that OAS 2.0 cannot
# express but that only carry annotations or codegen hints, so dropping them is safe.
OAS3_ONLY_SCHEMA_KEYS = {
    "examples",
    "deprecated",
    "writeOnly",
}

# Schema keywords whose semantics OAS 2.0 cannot express. Dropping them would silently
# change validation, so fail instead.
UNSUPPORTED_OAS3_SCHEMA_KEYS = {
    "contentEncoding",
    "contentMediaType",
    "oneOf",
    "anyOf",
    "not",
    "discriminator",
    "prefixItems",
    "contains",
    "minContains",
    "maxContains",
    "if",
    "then",
    "else",
    "patternProperties",
    "propertyNames",
    "dependentSchemas",
    "dependentRequired",
    "unevaluatedProperties",
    "unevaluatedItems",
    "$defs",
    "$id",
    "$schema",
    "$anchor",
    "$dynamicRef",
    "$dynamicAnchor",
    "$vocabulary",
}

# $ref siblings that only affect documentation or OAS 3.1 code generation, so dropping them
# when collapsing a $ref to OAS 2.0 loses nothing semantic. readOnly is not listed because
# OAS 2.0 supports it: dropping it would change generated clients, and OAS 2.0 forbids
# sibling keys next to $ref, so such a schema must fail the conversion instead.
DROPPABLE_REF_SIBLINGS = {
    "description",
    "title",
    "deprecated",
    "example",
    "examples",
    "writeOnly",
}


def check_ref_siblings(obj: dict) -> None:
    for k in obj:
        if k == "$ref" or k in DROPPABLE_REF_SIBLINGS or k.startswith("x-"):
            continue
        raise ValueError(f"OAS 3.1 $ref sibling {k!r} cannot be represented in OAS 2.0")


def rewrite_ref(ref: str) -> str:
    for old_prefix, new_prefix in REF_PREFIX_MAP:
        if ref.startswith(old_prefix):
            return new_prefix + ref[len(old_prefix):]
    if ref.startswith("#/components/"):
        raise ValueError(f"OAS 3.1 $ref {ref!r} has no OAS 2.0 equivalent")
    return ref


def is_number(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def nullable_ref(schema: dict):
    """Return the $ref of an `anyOf: [{$ref}, {type: null}]` schema (in either order), or None."""
    branches = schema.get("anyOf")
    if not isinstance(branches, list) or len(branches) != 2:
        return None
    null_branches = [b for b in branches if b == {"type": "null"}]
    ref_branches = [b for b in branches if isinstance(b, dict) and "$ref" in b]
    if len(null_branches) != 1 or len(ref_branches) != 1:
        return None
    check_ref_siblings(ref_branches[0])
    return ref_branches[0]["$ref"]


def convert_schema(schema):
    if not isinstance(schema, dict):
        return schema

    # A nullable reference becomes a $ref with x-nullable, which OAS 2.0 tooling such as
    # go-swagger reads despite the general ban on $ref siblings. Any other key next to the
    # anyOf is subject to the same rules as a $ref sibling.
    ref = nullable_ref(schema)
    if ref is not None:
        siblings = {k: v for k, v in schema.items() if k != "anyOf"}
        if "$ref" in siblings:
            raise ValueError("OAS 3.1 schema with both $ref and anyOf cannot be represented in OAS 2.0")
        check_ref_siblings(siblings)
        return {"$ref": rewrite_ref(ref), "x-nullable": True}

    # OAS 2.0 forbids sibling keys next to $ref.
    if "$ref" in schema:
        check_ref_siblings(schema)
        return {"$ref": rewrite_ref(schema["$ref"])}

    out = {}
    for k, v in schema.items():
        if k in UNSUPPORTED_OAS3_SCHEMA_KEYS:
            raise ValueError(f"OAS 3.1 schema keyword {k!r} cannot be represented in OAS 2.0")
        if k in OAS3_ONLY_SCHEMA_KEYS:
            continue
        if k == "nullable":
            # OAS 2.0 has no nullable keyword, but x-nullable is widely understood.
            if v:
                out["x-nullable"] = True
            continue
        if k == "type" and isinstance(v, list):
            non_null = [t for t in v if t != "null"]
            if len(non_null) != 1:
                raise ValueError(f"OAS 3.1 type list {v!r} cannot be represented in OAS 2.0")
            out["type"] = non_null[0]
            if len(non_null) != len(v):
                out["x-nullable"] = True
            continue
        if k in ("exclusiveMinimum", "exclusiveMaximum") and is_number(v):
            # OAS 3.1 uses a numeric exclusive bound, OAS 2.0 a boolean flag. Handled below
            # so the result does not depend on key order when minimum/maximum are also set.
            continue
        if k == "const":
            out["enum"] = [v]
            continue
        if k == "properties" and isinstance(v, dict):
            out["properties"] = {pk: convert_schema(pv) for pk, pv in v.items()}
            continue
        if k == "additionalProperties" and isinstance(v, dict):
            out["additionalProperties"] = convert_schema(v)
            continue
        if k == "items":
            out["items"] = convert_schema(v)
            continue
        if k == "allOf" and isinstance(v, list):
            out["allOf"] = [convert_schema(item) for item in v]
            continue
        out[k] = v

    # JSON Schema applies the non-exclusive and exclusive bounds together, so the exclusive
    # bound is only effective when the non-exclusive bound is not strictly stronger.
    for exclusive_key, bound_key, bound_is_stronger in (
        ("exclusiveMinimum", "minimum", lambda bound, exclusive: bound > exclusive),
        ("exclusiveMaximum", "maximum", lambda bound, exclusive: bound < exclusive),
    ):
        exclusive = schema.get(exclusive_key)
        if not is_number(exclusive):
            continue
        bound = schema.get(bound_key)
        if is_number(bound) and bound_is_stronger(bound, exclusive):
            # The non-exclusive bound already implies the exclusive one.
            out[bound_key] = bound
        else:
            out[bound_key] = exclusive
            out[exclusive_key] = True

    return out


def find_ref(schema):
    """Return the first $ref found anywhere in a schema, or None."""
    if isinstance(schema, dict):
        if "$ref" in schema:
            return schema["$ref"]
        for v in schema.values():
            ref = find_ref(v)
            if ref:
                return ref
    elif isinstance(schema, list):
        for v in schema:
            ref = find_ref(v)
            if ref:
                return ref
    return None


def convert_parameter(param: dict, component_schemas: dict = None) -> dict:
    if "$ref" in param:
        check_ref_siblings(param)
        return {"$ref": rewrite_ref(param["$ref"])}

    out = {}
    if param.get("in") == "cookie":
        raise ValueError(f"parameter {param.get('name')!r} is a cookie parameter, which OAS 2.0 cannot represent")
    if "content" in param:
        # OAS 2.0 has no representation for a parameter expressed with a media type object.
        raise ValueError(f"parameter {param.get('name')!r} uses 'content', which OAS 2.0 cannot represent")
    schema = param.get("schema")
    style = param.get("style")
    explode = param.get("explode")

    for k, v in param.items():
        if k in ("schema", "style", "explode", "allowReserved", "example", "examples"):
            continue
        out[k] = v

    if isinstance(schema, dict):
        if "$ref" in schema:
            check_ref_siblings(schema)
            ref = schema["$ref"]
            prefix = "#/components/schemas/"
            if not (ref.startswith(prefix) and component_schemas and ref[len(prefix):] in component_schemas):
                raise ValueError(f"non-body parameter {param.get('name')!r} uses unresolvable schema $ref {ref!r}")
            converted_schema = convert_schema(component_schemas[ref[len(prefix):]])
        else:
            converted_schema = convert_schema(schema)
        # OAS 2.0 non-body parameters cannot reference a definition, so no $ref may survive the inlining.
        ref = find_ref(converted_schema)
        if ref:
            raise ValueError(f"non-body parameter {param.get('name')!r} resolves to schema $ref {ref!r}, which OAS 2.0 cannot represent")
        for sk, sv in converted_schema.items():
            if sk not in out:
                out[sk] = sv

    if out.get("type") == "array":
        if style == "form" and explode is False:
            out["collectionFormat"] = "csv"
        elif style == "pipeDelimited":
            out["collectionFormat"] = "pipes"
        elif style == "spaceDelimited":
            out["collectionFormat"] = "ssv"
        elif out.get("in") == "query" and style in (None, "form") and explode is not False:
            out["collectionFormat"] = "multi"

    return out


def pick_content_schema(content: dict):
    if not content:
        return None
    schemas = [
        convert_schema(media_obj["schema"])
        for media_obj in content.values()
        if isinstance(media_obj, dict) and "schema" in media_obj
    ]
    if not schemas:
        return None
    # OAS 2.0 has a single schema per request/response, so media types with different
    # schemas cannot both be represented.
    for schema in schemas[1:]:
        if schema != schemas[0]:
            raise ValueError("OAS 3.1 media types with different schemas cannot be represented in OAS 2.0")
    return schemas[0]


def convert_response(resp: dict, component_schemas: dict = None) -> dict:
    if "$ref" in resp:
        check_ref_siblings(resp)
        return {"$ref": rewrite_ref(resp["$ref"])}

    out = {}
    for k, v in resp.items():
        if k == "links":
            raise ValueError("OAS 3.1 response 'links' cannot be represented in OAS 2.0")
        if k == "content":
            schema = pick_content_schema(v)
            if schema is not None:
                out["schema"] = schema
            continue
        if k == "headers" and isinstance(v, dict):
            out["headers"] = {hk: convert_parameter(hv, component_schemas) for hk, hv in v.items()}
            continue
        out[k] = v

    if "description" not in out:
        out["description"] = ""

    return out


def collect_response_media_types(resp: dict, component_responses: dict) -> list:
    if "$ref" in resp:
        ref = resp["$ref"]
        prefix = "#/components/responses/"
        if ref.startswith(prefix):
            target = component_responses.get(ref[len(prefix):], {})
            return list(target.get("content", {}).keys())
        return []
    return list(resp.get("content", {}).keys())


def convert_operation(op: dict, component_responses: dict, component_schemas: dict = None) -> dict:
    unsupported = {k for k in op if k not in OPERATION_KEYS and not k.startswith("x-")}
    if unsupported:
        raise ValueError(f"operation keys {sorted(unsupported)} cannot be represented in OAS 2.0")

    out = {}
    params = [convert_parameter(p, component_schemas) for p in op.get("parameters", [])]
    consumes = []
    produces = []

    if "requestBody" in op:
        rb = op["requestBody"]
        if "$ref" in rb:
            raise ValueError(f"requestBody $ref {rb['$ref']!r} is not supported by oas3to2")
        content = rb.get("content", {})
        for ct in content:
            if ct not in consumes:
                consumes.append(ct)
        body_schema = pick_content_schema(content)
        body_param = {
            "in": "body",
            "name": rb.get("x-body-name", "body"),
        }
        if "description" in rb:
            body_param["description"] = rb["description"]
        if "required" in rb:
            body_param["required"] = rb["required"]
        if body_schema is not None:
            body_param["schema"] = body_schema
        params.append(body_param)

    responses = {}
    for code, resp in op.get("responses", {}).items():
        for ct in collect_response_media_types(resp, component_responses):
            if ct not in produces:
                produces.append(ct)
        responses[code] = convert_response(resp, component_schemas)

    for k, v in op.items():
        if k in ("parameters", "requestBody", "responses"):
            continue
        out[k] = v

    if consumes:
        out["consumes"] = consumes
    if produces:
        out["produces"] = produces
    if params:
        out["parameters"] = params
    out["responses"] = responses

    return out


def convert_servers(servers: list):
    # OAS 2.0 has a single host and basePath, so servers may differ only in scheme.
    schemes = []
    hosts = set()
    base_paths = set()
    for srv in servers or []:
        url = srv.get("url", "")
        parsed = urlparse(url)
        if parsed.scheme and parsed.scheme not in schemes:
            schemes.append(parsed.scheme)
        if parsed.netloc:
            hosts.add(parsed.netloc)
        if parsed.path:
            base_paths.add(parsed.path)
    if len(hosts) > 1 or len(base_paths) > 1:
        raise ValueError(f"OAS 3.1 servers {[srv.get('url') for srv in servers]!r} differ in host or path, which OAS 2.0 cannot represent")
    if not schemes:
        schemes = ["http", "https"]
    host = hosts.pop() if hosts else "localhost"
    base_path = base_paths.pop() if base_paths else "/"
    return host, base_path, schemes


def convert_security_schemes(schemes: dict) -> dict:
    out = {}
    for name, scheme in schemes.items():
        s = dict(scheme)
        scheme_type = s.get("type")
        if scheme_type == "apiKey":
            if s.get("in") not in ("query", "header"):
                raise ValueError(f"security scheme {name!r} uses apiKey in {s.get('in')!r}, which OAS 2.0 cannot represent")
        elif scheme_type == "http":
            http_scheme = str(s.get("scheme", "")).lower()
            if http_scheme == "basic":
                s = {"type": "basic"}
            elif http_scheme == "bearer":
                s = {
                    "type": "apiKey",
                    "in": "header",
                    "name": "Authorization",
                }
            else:
                raise ValueError(f"security scheme {name!r} uses HTTP scheme {scheme.get('scheme')!r}, which OAS 2.0 cannot represent")
            if "description" in scheme:
                s["description"] = scheme["description"]
        else:
            # oauth2 has a different shape in OAS 2.0, and openIdConnect and mutualTLS have no equivalent.
            raise ValueError(f"security scheme {name!r} of type {scheme_type!r} is not supported by oas3to2")
        out[name] = s
    return out


def convert_oas3_to_oas2(oas3: dict) -> dict:
    unsupported = {k for k in oas3 if k not in TOP_LEVEL_KEYS and not k.startswith("x-")}
    if unsupported:
        raise ValueError(f"OAS 3.1 top-level keys {sorted(unsupported)} cannot be represented in OAS 2.0")

    components = oas3.get("components", {})
    unsupported = set(components) - COMPONENT_KEYS
    if unsupported:
        raise ValueError(f"OAS 3.1 components keys {sorted(unsupported)} cannot be represented in OAS 2.0")
    component_schemas = components.get("schemas", {})
    component_responses = components.get("responses", {})

    host, base_path, schemes = convert_servers(oas3.get("servers", []))

    oas2 = {
        "swagger": "2.0",
        "info": oas3.get("info", {}),
        "host": host,
        "basePath": base_path,
        "schemes": schemes,
        "consumes": ["application/json"],
        "produces": ["application/json"],
    }
    for k, v in oas3.items():
        if k.startswith("x-") or k == "externalDocs":
            oas2[k] = v

    paths = {}
    for path_key, path_item in oas3.get("paths", {}).items():
        out_item = {}
        for k in path_item:
            if k in HTTP_METHODS or k in ("parameters", "summary", "description"):
                continue
            raise ValueError(f"path item {path_key!r} key {k!r} cannot be represented in OAS 2.0")
        if "parameters" in path_item:
            out_item["parameters"] = [convert_parameter(p, component_schemas) for p in path_item["parameters"]]
        for method in HTTP_METHODS:
            if method in path_item:
                out_item[method] = convert_operation(path_item[method], component_responses, component_schemas)
        paths[path_key] = out_item
    oas2["paths"] = paths

    if "schemas" in components:
        oas2["definitions"] = {
            name: convert_schema(schema)
            for name, schema in component_schemas.items()
        }

    if "parameters" in components:
        oas2["parameters"] = {
            name: convert_parameter(param, component_schemas)
            for name, param in components["parameters"].items()
        }

    if component_responses:
        oas2["responses"] = {
            name: convert_response(resp, component_schemas)
            for name, resp in component_responses.items()
        }

    if "securitySchemes" in components:
        oas2["securityDefinitions"] = convert_security_schemes(components["securitySchemes"])

    if "security" in oas3:
        oas2["security"] = oas3["security"]

    if "tags" in oas3:
        oas2["tags"] = oas3["tags"]

    return oas2


def main():
    oas3 = json.load(sys.stdin)
    oas2 = convert_oas3_to_oas2(oas3)
    json.dump(oas2, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
