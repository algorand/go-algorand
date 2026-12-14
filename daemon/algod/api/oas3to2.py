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
# when collapsing a $ref to OAS 2.0 loses nothing semantic. A description next to a schema or
# response $ref is kept all the same (see ref_with_description). readOnly is not listed because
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


SCHEMA_REF_PREFIX = "#/components/schemas/"

# Hinted schemas that algod.oas2.json keeps as named opaque definitions, because the legacy 2.0
# spec referenced them by name. References to every other hinted schema are inlined.
ALGOD_NAMED_OPAQUE_SCHEMAS = frozenset({"LedgerStateDelta"})

# Schemas without x-algorand-format whose references algod.oas2.json inlines as an opaque schema
# holding only the JSON type, because the legacy 2.0 spec described them as untyped objects.
ALGOD_UNTYPED_SCHEMAS = frozenset({"SourceMap"})

# Enum schemas whose references algod.oas2.json inlines, because the legacy 2.0 spec declared these
# enums inline, documented only by the description of the property or parameter that used them.
ALGOD_INLINED_ENUM_SCHEMAS = frozenset({
    "AccountApplicationsInclude",
    "AccountInformationExclude",
    "AccountStatus",
    "BoxesInclude",
    "JsonResponseFormat",
    "PeerStatusConnectionType",
    "PeerStatusNetworkType",
    "ProofHashType",
    "ResponseFormat",
    "SigType",
    "TransactionType",
})

# Keys merged into algod.oas2.json, by JSON pointer, where the legacy 2.0 spec differs from the OAS 3.1
# source in a way that changes generated SDK code. A None value removes the key.
ALGOD_LEGACY_OVERRIDES = {
    "/definitions/LedgerStateDelta": {"description": "Ledger StateDelta object"},
    # Simulate requests took each signed transaction as a JSON-encoded string.
    "/definitions/SimulateRequestTransactionGroup/properties/txns/items": {"type": "string", "format": "json"},
    "/responses/BlockResponse/schema/properties/block": {"description": "Block header data."},
    "/responses/BlockResponse/schema/properties/cert": {
        "description": "Optional certificate object. This is only included when the format is set to message pack.",
    },
    "/responses/CompileResponse/schema/properties/sourcemap": {"description": "JSON of the source map"},
    # The legacy spec had no enum here, and SDK generators turn a string enum into an enum type.
    "/definitions/Account/properties/status": {"enum": None},
    # SDK generators skip definitions and responses tagged private.
    "/definitions/DebugSettingsProf": {"tags": ["private"]},
    "/definitions/NodeConfig": {"tags": ["private"]},
    "/responses/CatchpointAbortResponse": {"tags": ["private"]},
    "/responses/CatchpointStartResponse": {"tags": ["private"]},
    # Integer parameters, by position, that kept their format next to x-go-type (see
    # drop_go_typed_integer_formats).
    "/paths/~1v2~1applications~1{application-id}~1boxes/get/parameters/6": {"format": "uint64"},
    "/paths/~1v2~1participation~1generate~1{address}/post/parameters/2": {"format": "uint64"},
    "/paths/~1v2~1participation~1generate~1{address}/post/parameters/3": {"format": "uint64"},
    # Endpoints whose msgpack response does not have the documented schema document only JSON for
    # their format parameter. The legacy spec offered both formats through the shared parameter.
    **{
        f"/paths/{path}/get/parameters/{index}": {
            "$ref": "#/parameters/format", "description": None, "enum": None, "in": None, "name": None, "type": None,
        }
        for path, index in (
            ("~1v2~1accounts~1{address}", 2),
            ("~1v2~1accounts~1{address}~1applications~1{application-id}", 2),
            ("~1v2~1accounts~1{address}~1assets~1{asset-id}", 2),
            ("~1v2~1blocks~1{round}~1transactions~1{txid}~1proof", 3),
        )
    },
    # Integers without x-go-type that the legacy spec left without a format.
    "/definitions/GenesisAllocation/properties/state/properties/onl": {"format": None},
    "/definitions/LightBlockHeaderProof/properties/treedepth": {"format": None},
    "/definitions/PendingTransactionResponse/properties/close-rewards": {"format": None},
    "/responses/PendingTransactionsResponse/schema/properties/total-transactions": {"format": None},
    # Addresses the legacy spec typed as plain strings. SDK generators map the Address hint to
    # an address type, which would change the generated field types.
    "/definitions/Account/properties/address": {"x-algorand-format": None},
    "/definitions/AccountStateDelta/properties/address": {"x-algorand-format": None},
    "/definitions/AssetParams/properties/clawback": {"x-algorand-format": None},
    "/definitions/AssetParams/properties/creator": {"x-algorand-format": None},
    "/definitions/AssetParams/properties/freeze": {"x-algorand-format": None},
    "/definitions/AssetParams/properties/manager": {"x-algorand-format": None},
    "/definitions/AssetParams/properties/reserve": {"x-algorand-format": None},
    "/definitions/GenesisAllocation/properties/addr": {"x-algorand-format": None},
    "/parameters/address": {"x-algorand-format": None},
    # Transaction and group IDs the legacy spec typed as plain strings. SDK generators map the
    # Digest hint to a digest type.
    "/paths/~1v2~1blocks~1{round}~1transactions~1{txid}~1proof/get/parameters/1": {"x-algorand-format": None},
    "/paths/~1v2~1deltas~1txn~1group~1{id}/get/parameters/0": {"x-algorand-format": None},
    "/paths/~1v2~1transactions~1pending~1{txid}/get/parameters/0": {"x-algorand-format": None},
    "/definitions/NodeConfig/properties/PriorityPeers": {"x-algorand-key-format": None},
}


def check_ref_siblings(obj: dict) -> None:
    for k in obj:
        if k == "$ref" or k in DROPPABLE_REF_SIBLINGS or k.startswith("x-"):
            continue
        raise ValueError(f"OAS 3.1 $ref sibling {k!r} cannot be represented in OAS 2.0")


def ref_with_description(ref: str, siblings: dict) -> dict:
    """Return an OAS 2.0 $ref, keeping the description written next to it.

    OAS 2.0 ignores $ref siblings, but SDK generators read this description for the field or
    response it documents, and the legacy 2.0 spec relied on that.
    """
    out = {"$ref": rewrite_ref(ref)}
    if "description" in siblings:
        out["description"] = siblings["description"]
    return out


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
        return dict(ref_with_description(ref, siblings), **{"x-nullable": True})

    if "$ref" in schema:
        check_ref_siblings(schema)
        return ref_with_description(schema["$ref"], schema)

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


def opaque_schemas(component_schemas: dict, untyped_schemas=frozenset()) -> dict:
    """Return the opaque OAS 3.1 form of each component schema that carries x-algorand-format.

    SDK generators map x-algorand-format to a hand-written type, so OAS 2.0 consumers only need the
    hint and the JSON type, not the schema's properties. Schemas named in untyped_schemas are
    reduced to their JSON type alone, which SDK generators map to an untyped value.
    """
    out = {}
    for name in untyped_schemas:
        schema = component_schemas.get(name)
        if schema is None or "x-algorand-format" in schema:
            raise ValueError(f"untyped schema {name!r} is not a component schema without x-algorand-format")
        if "type" not in schema:
            raise ValueError(f"untyped schema {name!r} has no type")
        out[name] = {"type": schema["type"]}
    for name, schema in component_schemas.items():
        if "x-algorand-format" not in schema:
            continue
        if "type" not in schema:
            raise ValueError(f"schema {name!r} has x-algorand-format but no type")
        out[name] = {"type": schema["type"], "x-algorand-format": schema["x-algorand-format"]}
    return out


def opaque_ref_target(ref: str, opaque: dict):
    if ref.startswith(SCHEMA_REF_PREFIX):
        return opaque.get(ref[len(SCHEMA_REF_PREFIX):])
    return None


def inline_opaque_refs(node, opaque: dict):
    """Replace each schema $ref to a name in `opaque` with that opaque schema.

    A description next to the $ref, or next to the anyOf of a nullable reference, is kept on the
    inlined schema. Nullable references become a nullable type, which convert_schema emits as
    x-nullable.
    """
    if isinstance(node, list):
        return [inline_opaque_refs(v, opaque) for v in node]
    if not isinstance(node, dict):
        return node

    ref = nullable_ref(node)
    target = opaque_ref_target(ref, opaque) if ref is not None else None
    if target is not None:
        siblings = {k: v for k, v in node.items() if k != "anyOf"}
        check_ref_siblings(siblings)
        out = dict(target, type=[target["type"], "null"])
    else:
        target = opaque_ref_target(node.get("$ref", ""), opaque)
        if target is None:
            return {k: inline_opaque_refs(v, opaque) for k, v in node.items()}
        siblings = node
        check_ref_siblings(siblings)
        out = dict(target)
    if "description" in siblings:
        out["description"] = siblings["description"]
    return out


def inline_enum_refs(node, enums: dict):
    """Replace each schema $ref to a name in `enums` with that enum schema.

    The inlined schema keeps the siblings of the $ref, such as its description, but not the enum
    schema's own description, x-enum-descriptions, and x-enum-varnames, which the legacy 2.0 spec
    did not have.
    """
    if isinstance(node, list):
        return [inline_enum_refs(v, enums) for v in node]
    if not isinstance(node, dict):
        return node
    ref = node.get("$ref", "")
    if ref.startswith(SCHEMA_REF_PREFIX) and ref[len(SCHEMA_REF_PREFIX):] in enums:
        check_ref_siblings(node)
        schema = enums[ref[len(SCHEMA_REF_PREFIX):]]
        out = {k: v for k, v in schema.items() if k not in ("description", "x-enum-descriptions", "x-enum-varnames")}
        out.update((k, v) for k, v in node.items() if k != "$ref")
        return out
    return {k: inline_enum_refs(v, enums) for k, v in node.items()}


def collect_refs(node, refs: set) -> None:
    if isinstance(node, dict):
        ref = node.get("$ref")
        if isinstance(ref, str):
            refs.add(ref)
        for v in node.values():
            collect_refs(v, refs)
    elif isinstance(node, list):
        for v in node:
            collect_refs(v, refs)


def reachable_schemas(roots, schemas: dict, prefix: str) -> set:
    """Return the names in `schemas` reachable through $refs with `prefix` from `roots`."""
    refs = set()
    collect_refs(roots, refs)
    pending = [r[len(prefix):] for r in refs if r.startswith(prefix)]
    seen = set()
    while pending:
        name = pending.pop()
        if name in seen or name not in schemas:
            continue
        seen.add(name)
        refs = set()
        collect_refs(schemas[name], refs)
        pending.extend(r[len(prefix):] for r in refs if r.startswith(prefix))
    return seen


def resolve_pointer(doc, pointer: str):
    node = doc
    for token in pointer.split("/")[1:]:
        token = token.replace("~1", "/").replace("~0", "~")
        if isinstance(node, list) and token.isdigit() and int(token) < len(node):
            node = node[int(token)]
        elif isinstance(node, dict) and token in node:
            node = node[token]
        else:
            return None
    return node


def drop_go_typed_integer_formats(node) -> None:
    """Remove format from each integer schema or parameter that has x-go-type.

    The legacy algod 2.0 spec left format off integers whose Go type x-go-type sets, and SDK
    generators map format uint64 to a wider type than a plain integer (BigInteger in Java).
    """
    if isinstance(node, dict):
        if node.get("type") == "integer" and "x-go-type" in node:
            node.pop("format", None)
        for v in node.values():
            drop_go_typed_integer_formats(v)
    elif isinstance(node, list):
        for v in node:
            drop_go_typed_integer_formats(v)


def apply_overrides(doc, overrides: dict) -> None:
    """Merge the keys of each entry of overrides into the object at its JSON pointer in doc.

    A None value removes the key. Every override must change its target, so that one the source
    spec has caught up with fails instead of silently staying in place.
    """
    for pointer, keys in overrides.items():
        target = resolve_pointer(doc, pointer)
        if not isinstance(target, dict):
            raise ValueError(f"override target {pointer!r} is not an object")
        if all((k not in target) if v is None else target.get(k) == v for k, v in keys.items()):
            raise ValueError(f"override of {pointer!r} does not change it")
        for k, v in keys.items():
            if v is None:
                if k not in target:
                    raise ValueError(f"override of {pointer!r} removes missing key {k!r}")
                del target[k]
            else:
                target[k] = v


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
        return ref_with_description(resp["$ref"], resp)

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


def convert_oas3_to_oas2(
    oas3: dict,
    named_opaque_schemas=frozenset(),
    overrides=None,
    untyped_schemas=frozenset(),
    go_typed_integer_formats=True,
    inlined_enum_schemas=frozenset(),
) -> dict:
    """Convert an OAS 3.1 document to OAS 2.0.

    References to a component schema that carries x-algorand-format are inlined as an opaque
    schema holding only its type, hint, and the reference's description. Schemas named in
    named_opaque_schemas instead stay definitions, reduced to that opaque form plus their own
    description. References to schemas named in untyped_schemas are inlined as their type alone.
    References to the enum schemas named in inlined_enum_schemas are inlined, as described by
    inline_enum_refs.
    Definitions that are no longer reachable as a result are dropped.
    go_typed_integer_formats=False removes format from integers that have x-go-type.
    overrides is applied last, as described by apply_overrides.
    """
    unsupported = {k for k in oas3 if k not in TOP_LEVEL_KEYS and not k.startswith("x-")}
    if unsupported:
        raise ValueError(f"OAS 3.1 top-level keys {sorted(unsupported)} cannot be represented in OAS 2.0")

    components = oas3.get("components", {})
    unsupported = set(components) - COMPONENT_KEYS
    if unsupported:
        raise ValueError(f"OAS 3.1 components keys {sorted(unsupported)} cannot be represented in OAS 2.0")

    original_schemas = components.get("schemas", {})
    unreachable_before = set(original_schemas) - reachable_schemas(
        [{k: v for k, v in oas3.items() if k != "components"}, {k: v for k, v in components.items() if k != "schemas"}],
        original_schemas,
        SCHEMA_REF_PREFIX,
    )
    opaque = opaque_schemas(original_schemas, untyped_schemas)
    for name in named_opaque_schemas:
        if name not in opaque or name in untyped_schemas:
            raise ValueError(f"named opaque schema {name!r} is not a component schema with x-algorand-format")
    inlined = {name: schema for name, schema in opaque.items() if name not in named_opaque_schemas}
    oas3 = inline_opaque_refs(oas3, inlined)
    enums = {}
    for name in inlined_enum_schemas:
        schema = original_schemas.get(name)
        if schema is None or "enum" not in schema or "x-algorand-format" in schema:
            raise ValueError(f"inlined enum schema {name!r} is not a component enum schema without x-algorand-format")
        enums[name] = schema
    oas3 = inline_enum_refs(oas3, enums)
    components = oas3.get("components", {})
    if "schemas" in components:
        for name in named_opaque_schemas:
            schema = dict(opaque[name])
            if "description" in original_schemas[name]:
                schema["description"] = original_schemas[name]["description"]
            components["schemas"][name] = schema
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

    if "definitions" in oas2:
        definitions = oas2["definitions"]
        reachable = reachable_schemas(
            {k: v for k, v in oas2.items() if k != "definitions"}, definitions, "#/definitions/",
        )
        for name in set(definitions) - reachable - unreachable_before:
            del definitions[name]

    if not go_typed_integer_formats:
        drop_go_typed_integer_formats(oas2)

    apply_overrides(oas2, overrides or {})

    return oas2


def main():
    oas3 = json.load(sys.stdin)
    oas2 = convert_oas3_to_oas2(
        oas3,
        named_opaque_schemas=ALGOD_NAMED_OPAQUE_SCHEMAS,
        overrides=ALGOD_LEGACY_OVERRIDES,
        untyped_schemas=ALGOD_UNTYPED_SCHEMAS,
        go_typed_integer_formats=False,
        inlined_enum_schemas=ALGOD_INLINED_ENUM_SCHEMAS,
    )
    json.dump(oas2, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
