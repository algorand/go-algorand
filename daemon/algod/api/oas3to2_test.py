#!/usr/bin/env python3
"""Unit tests for oas3to2.py. Run with `python3 oas3to2_test.py`."""

import unittest

from oas3to2 import convert_oas3_to_oas2, convert_parameter, convert_response, convert_schema


class RefTest(unittest.TestCase):
    def test_rewrites_component_refs(self):
        oas2 = convert_oas3_to_oas2({
            "components": {
                "schemas": {
                    "Thing": {"type": "object", "properties": {"self": {"$ref": "#/components/schemas/Thing"}}},
                    "Wrapper": {"type": "object", "properties": {"thing": {"$ref": "#/components/schemas/Thing"}}},
                },
                "parameters": {"p": {"name": "p", "in": "query", "schema": {"type": "string"}}},
                "responses": {"r": {"description": "ok", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Wrapper"}}}}},
            },
            "paths": {
                "/x": {
                    "get": {
                        "parameters": [{"$ref": "#/components/parameters/p"}],
                        "responses": {"200": {"$ref": "#/components/responses/r"}},
                    }
                }
            },
        })
        self.assertEqual(
            oas2["definitions"]["Thing"]["properties"]["self"],
            {"$ref": "#/definitions/Thing"},
        )
        self.assertEqual(oas2["paths"]["/x"]["get"]["parameters"], [{"$ref": "#/parameters/p"}])
        self.assertEqual(oas2["paths"]["/x"]["get"]["responses"]["200"], {"$ref": "#/responses/r"})
        self.assertEqual(
            oas2["definitions"]["Wrapper"]["properties"]["thing"],
            {"$ref": "#/definitions/Thing"},
        )

    def test_keeps_only_description_ref_sibling(self):
        schema = {"$ref": "#/components/schemas/Thing", "description": "d", "title": "t", "x-go-name": "Thing"}
        self.assertEqual(convert_schema(schema), {"$ref": "#/definitions/Thing", "description": "d"})

    def test_keeps_description_next_to_response_ref(self):
        self.assertEqual(
            convert_response({"$ref": "#/components/responses/r", "description": "d"}),
            {"$ref": "#/responses/r", "description": "d"},
        )

    def test_drops_description_next_to_parameter_ref(self):
        self.assertEqual(
            convert_parameter({"$ref": "#/components/parameters/p", "description": "d"}),
            {"$ref": "#/parameters/p"},
        )

    def test_rejects_semantic_ref_siblings(self):
        for sibling in ({"nullable": True}, {"maxLength": 3}, {"type": "string"}):
            with self.subTest(sibling=sibling):
                with self.assertRaises(ValueError):
                    convert_schema({"$ref": "#/components/schemas/Thing", **sibling})

    def test_rejects_read_only_ref_sibling(self):
        with self.assertRaises(ValueError):
            convert_schema({"$ref": "#/components/schemas/Thing", "readOnly": True})

    def test_preserves_read_only_on_plain_schema(self):
        self.assertEqual(
            convert_schema({"type": "string", "readOnly": True}),
            {"type": "string", "readOnly": True},
        )

    def test_rejects_semantic_siblings_on_parameters_and_responses(self):
        with self.assertRaises(ValueError):
            convert_parameter({"$ref": "#/components/parameters/p", "required": True})

    def test_rejects_semantic_siblings_on_parameter_schema(self):
        schemas = {"Limit": {"format": "uint64", "type": "integer"}}
        with self.assertRaises(ValueError):
            convert_parameter(
                {"name": "limit", "in": "query", "schema": {"$ref": "#/components/schemas/Limit", "maximum": 10}},
                schemas,
            )

    def test_rejects_unmapped_component_refs(self):
        for ref in (
            "#/components/headers/h",
            "#/components/requestBodies/b",
            "#/components/examples/e",
            "#/components/links/l",
            "#/components/callbacks/c",
        ):
            with self.subTest(ref=ref):
                with self.assertRaises(ValueError):
                    convert_schema({"$ref": ref})


class SchemaTest(unittest.TestCase):
    def test_nullable_type_list_sets_x_nullable(self):
        self.assertEqual(
            convert_schema({"type": ["string", "null"]}),
            {"type": "string", "x-nullable": True},
        )
        self.assertEqual(
            convert_schema({"type": ["object", "null"], "properties": {}}),
            {"type": "object", "properties": {}, "x-nullable": True},
        )

    def test_nullable_keyword_sets_x_nullable(self):
        self.assertEqual(
            convert_schema({"type": "string", "nullable": True}),
            {"type": "string", "x-nullable": True},
        )
        self.assertEqual(convert_schema({"type": "string", "nullable": False}), {"type": "string"})

    def test_rejects_real_type_unions(self):
        for types in (["string", "integer"], ["string", "integer", "null"], ["null"]):
            with self.subTest(types=types):
                with self.assertRaises(ValueError):
                    convert_schema({"type": types})

    def test_const_becomes_single_value_enum(self):
        self.assertEqual(convert_schema({"const": "x"}), {"enum": ["x"]})

    def test_numeric_exclusive_bounds(self):
        self.assertEqual(
            convert_schema({"minimum": 1, "exclusiveMinimum": 1}),
            {"minimum": 1, "exclusiveMinimum": True},
        )
        self.assertEqual(
            convert_schema({"exclusiveMinimum": 1}),
            {"minimum": 1, "exclusiveMinimum": True},
        )
        self.assertEqual(
            convert_schema({"exclusiveMaximum": 9}),
            {"maximum": 9, "exclusiveMaximum": True},
        )
        # OAS 2.0 style boolean exclusiveMinimum passes through untouched.
        self.assertEqual(
            convert_schema({"minimum": 1, "exclusiveMinimum": True}),
            {"minimum": 1, "exclusiveMinimum": True},
        )

    def test_numeric_exclusive_bounds_keep_stronger_inclusive_bound(self):
        self.assertEqual(
            convert_schema({"exclusiveMinimum": 5, "minimum": 10}),
            {"minimum": 10},
        )
        self.assertEqual(
            convert_schema({"minimum": 10, "exclusiveMinimum": 5}),
            {"minimum": 10},
        )
        self.assertEqual(
            convert_schema({"maximum": 5, "exclusiveMaximum": 20}),
            {"maximum": 5},
        )
        self.assertEqual(
            convert_schema({"exclusiveMaximum": 20, "maximum": 5}),
            {"maximum": 5},
        )

    def test_numeric_exclusive_bounds_are_order_independent(self):
        expected = {"minimum": 5, "exclusiveMinimum": True}
        self.assertEqual(convert_schema({"exclusiveMinimum": 5, "minimum": 0}), expected)
        self.assertEqual(convert_schema({"minimum": 0, "exclusiveMinimum": 5}), expected)

    def test_rejects_tuple_and_conditional_keywords(self):
        for keyword, value in (
            ("prefixItems", []),
            ("contains", {"type": "string"}),
            ("patternProperties", {}),
            ("if", {}),
            ("unevaluatedProperties", False),
            ("discriminator", {"propertyName": "kind"}),
        ):
            with self.subTest(keyword=keyword):
                with self.assertRaises(ValueError):
                    convert_schema({keyword: value})

    def test_drops_oas3_only_keywords(self):
        self.assertEqual(
            convert_schema({"type": "string", "examples": ["a"], "deprecated": True, "writeOnly": True}),
            {"type": "string"},
        )

    def test_rejects_unrepresentable_validation_keywords(self):
        for keyword, value in (
            ("contentEncoding", "base64"),
            ("contentMediaType", "application/json"),
        ):
            with self.subTest(keyword=keyword):
                with self.assertRaises(ValueError):
                    convert_schema({"type": "string", keyword: value})

    def test_rejects_combinators(self):
        for keyword in ("oneOf", "anyOf", "not"):
            with self.subTest(keyword=keyword):
                with self.assertRaises(ValueError):
                    convert_schema({keyword: []})

    def test_nullable_ref_sets_x_nullable(self):
        ref = {"$ref": "#/components/schemas/Thing"}
        null = {"type": "null"}
        expected = {"$ref": "#/definitions/Thing", "x-nullable": True}
        self.assertEqual(convert_schema({"anyOf": [ref, null]}), expected)
        self.assertEqual(convert_schema({"anyOf": [null, ref]}), expected)
        # As for a plain $ref, only a description sibling is kept.
        self.assertEqual(
            convert_schema({"anyOf": [ref, null], "description": "d", "x-go-name": "T"}),
            dict(expected, description="d"),
        )
        # The form is recognized inside properties.
        self.assertEqual(
            convert_schema({"type": "object", "properties": {"t": {"anyOf": [ref, null]}}}),
            {"type": "object", "properties": {"t": expected}},
        )

    def test_rejects_other_any_of_forms(self):
        ref = {"$ref": "#/components/schemas/Thing"}
        other = {"$ref": "#/components/schemas/Other"}
        null = {"type": "null"}
        for schema in (
            {"anyOf": [ref]},
            {"anyOf": [null]},
            {"anyOf": [ref, other]},
            {"anyOf": [null, null]},
            {"anyOf": [ref, null, {"type": "string"}]},
            {"anyOf": [{"type": "string"}, null]},
            {"anyOf": [ref, {"type": "null", "description": "d"}]},
            {"anyOf": [ref, {"type": ["null"]}]},
            {"anyOf": [{**ref, "maxLength": 3}, null]},
            {"anyOf": [ref, null], "nullable": True},
            {"anyOf": [ref, null], "readOnly": True},
            {"anyOf": [ref, null], "$ref": "#/components/schemas/Other"},
            {"oneOf": [ref, null]},
            {"anyOf": [ref, null], "oneOf": [ref, null]},
        ):
            with self.subTest(schema=schema):
                with self.assertRaises(ValueError):
                    convert_schema(schema)


class ParameterTest(unittest.TestCase):
    def test_inlines_component_schema(self):
        schemas = {"Limit": {"format": "uint64", "type": "integer"}}
        param = convert_parameter(
            {"name": "limit", "in": "query", "schema": {"$ref": "#/components/schemas/Limit"}},
            schemas,
        )
        self.assertEqual(param, {"name": "limit", "in": "query", "format": "uint64", "type": "integer"})

    def test_rejects_unresolvable_schema_ref(self):
        with self.assertRaises(ValueError):
            convert_parameter({"name": "p", "in": "query", "schema": {"$ref": "#/components/schemas/Missing"}}, {})

    def test_rejects_nested_schema_ref(self):
        schemas = {"Limit": {"items": {"$ref": "#/components/schemas/Other"}, "type": "array"}}
        with self.assertRaises(ValueError):
            convert_parameter({"name": "p", "in": "query", "schema": {"$ref": "#/components/schemas/Limit"}}, schemas)

    def test_array_collection_formats(self):
        cases = [
            ({"style": "form", "explode": False}, "csv"),
            ({"style": "pipeDelimited"}, "pipes"),
            ({"style": "spaceDelimited"}, "ssv"),
            ({"style": "form"}, "multi"),
            ({}, "multi"),
        ]
        for extra, expected in cases:
            with self.subTest(extra=extra):
                param = convert_parameter(
                    {"name": "p", "in": "query", "schema": {"items": {"type": "string"}, "type": "array"}, **extra}
                )
                self.assertEqual(param["collectionFormat"], expected)

    def test_header_array_has_no_collection_format(self):
        param = convert_parameter({"in": "header", "schema": {"items": {"type": "string"}, "type": "array"}})
        self.assertNotIn("collectionFormat", param)

    def test_rejects_cookie_parameter(self):
        with self.assertRaises(ValueError):
            convert_parameter({"name": "c", "in": "cookie", "schema": {"type": "string"}})

    def test_rejects_content_parameter(self):
        with self.assertRaises(ValueError):
            convert_parameter({"name": "p", "in": "query", "content": {"application/json": {"schema": {"type": "string"}}}})


class OperationTest(unittest.TestCase):
    def test_request_body_becomes_body_parameter(self):
        oas2 = convert_oas3_to_oas2({
            "paths": {
                "/x": {
                    "post": {
                        "requestBody": {
                            "x-body-name": "rawtxn",
                            "required": True,
                            "content": {"application/x-binary": {"schema": {"format": "binary", "type": "string"}}},
                        },
                        "responses": {"200": {"description": "ok", "content": {"application/json": {"schema": {"type": "string"}}}}},
                    }
                }
            },
        })
        op = oas2["paths"]["/x"]["post"]
        self.assertEqual(op["consumes"], ["application/x-binary"])
        self.assertEqual(op["produces"], ["application/json"])
        self.assertEqual(op["parameters"], [{
            "in": "body",
            "name": "rawtxn",
            "required": True,
            "schema": {"format": "binary", "type": "string"},
        }])
        self.assertEqual(op["responses"]["200"]["schema"], {"type": "string"})

    def test_body_parameter_defaults_to_body(self):
        oas3 = {"paths": {"/x": {"post": {
            "requestBody": {"content": {"application/json": {"schema": {"properties": {}, "type": "object"}}}},
            "responses": {"200": {"description": "ok"}},
        }}}}
        op = convert_oas3_to_oas2(oas3)["paths"]["/x"]["post"]
        self.assertEqual(op["parameters"][0]["name"], "body")

    def test_rejects_request_body_ref(self):
        oas3 = {"paths": {"/x": {"post": {
            "requestBody": {"$ref": "#/components/requestBodies/b"},
            "responses": {"200": {"description": "ok"}},
        }}}}
        with self.assertRaises(ValueError):
            convert_oas3_to_oas2(oas3)

    def test_collects_produces_through_response_refs(self):
        oas2 = convert_oas3_to_oas2({
            "components": {"responses": {"r": {
                "description": "ok",
                "content": {"application/msgpack": {"schema": {"properties": {}, "type": "object"}}},
            }}},
            "paths": {"/x": {"get": {"responses": {"200": {"$ref": "#/components/responses/r"}}}}},
        })
        self.assertEqual(oas2["paths"]["/x"]["get"]["produces"], ["application/msgpack"])

    def test_response_without_description_gets_empty_one(self):
        oas2 = convert_oas3_to_oas2({"paths": {"/x": {"get": {"responses": {"204": {}}}}}})
        self.assertEqual(oas2["paths"]["/x"]["get"]["responses"]["204"], {"description": ""})

    def test_accepts_path_level_summary_and_description(self):
        oas2 = convert_oas3_to_oas2({
            "paths": {"/x": {"summary": "s", "description": "d", "get": {"responses": {"200": {"description": "ok"}}}}},
        })
        self.assertIn("get", oas2["paths"]["/x"])

    def test_rejects_unsupported_path_item_keys(self):
        for key, value in (("trace", {}), ("servers", []), ("$ref", "#/components/pathItems/p")):
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    convert_oas3_to_oas2({"paths": {"/x": {key: value}}})

    def test_rejects_unsupported_operation_keys(self):
        for key, value in (("callbacks", {}), ("servers", [{"url": "http://other.test/"}]), ("bogus", 1)):
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    convert_oas3_to_oas2({"paths": {"/x": {"get": {key: value, "responses": {"200": {"description": "ok"}}}}}})

    def test_preserves_operation_vendor_extensions(self):
        oas2 = convert_oas3_to_oas2({"paths": {"/x": {"get": {"x-custom": 1, "responses": {"200": {"description": "ok"}}}}}})
        self.assertEqual(oas2["paths"]["/x"]["get"]["x-custom"], 1)

    def test_rejects_media_types_with_different_schemas(self):
        oas3 = {"paths": {"/x": {"get": {"responses": {"200": {
            "description": "ok",
            "content": {
                "application/json": {"schema": {"type": "string"}},
                "application/msgpack": {"schema": {"type": "integer"}},
            },
        }}}}}}
        with self.assertRaises(ValueError):
            convert_oas3_to_oas2(oas3)

    def test_rejects_response_links(self):
        oas3 = {"paths": {"/x": {"get": {"responses": {"200": {"description": "ok", "links": {}}}}}}}
        with self.assertRaises(ValueError):
            convert_oas3_to_oas2(oas3)


class DocumentTest(unittest.TestCase):
    def test_servers_and_security_schemes(self):
        oas2 = convert_oas3_to_oas2({
            "servers": [{"url": "http://example.test/api/"}, {"url": "https://example.test/api/"}],
            "components": {"securitySchemes": {
                "api_key": {"type": "apiKey", "in": "header", "name": "X-Algo-API-Token"},
                "basic_auth": {"type": "http", "scheme": "basic"},
                "bearer_auth": {"type": "http", "scheme": "bearer"},
            }},
            "security": [{"api_key": []}],
        })
        self.assertEqual(oas2["host"], "example.test")
        self.assertEqual(oas2["basePath"], "/api/")
        self.assertEqual(oas2["schemes"], ["http", "https"])
        self.assertEqual(oas2["securityDefinitions"]["api_key"]["type"], "apiKey")
        self.assertEqual(oas2["securityDefinitions"]["basic_auth"], {"type": "basic"})
        self.assertEqual(oas2["securityDefinitions"]["bearer_auth"], {"type": "apiKey", "in": "header", "name": "Authorization"})
        self.assertEqual(oas2["security"], [{"api_key": []}])

    def test_keeps_http_security_scheme_description(self):
        oas2 = convert_oas3_to_oas2({"components": {"securitySchemes": {
            "basic_auth": {"type": "http", "scheme": "basic", "description": "d"},
        }}})
        self.assertEqual(oas2["securityDefinitions"]["basic_auth"], {"type": "basic", "description": "d"})

    def test_rejects_unsupported_security_schemes(self):
        for scheme in (
            {"type": "apiKey", "in": "cookie", "name": "c"},
            {"type": "http", "scheme": "digest"},
            {"type": "oauth2", "flows": {}},
            {"type": "openIdConnect", "openIdConnectUrl": "https://example.test/"},
            {"type": "mutualTLS"},
        ):
            with self.subTest(scheme=scheme):
                with self.assertRaises(ValueError):
                    convert_oas3_to_oas2({"components": {"securitySchemes": {"s": scheme}}})

    def test_rejects_servers_with_different_hosts_or_paths(self):
        for servers in (
            [{"url": "http://a.test/"}, {"url": "http://b.test/"}],
            [{"url": "http://a.test/v1"}, {"url": "http://a.test/v2"}],
        ):
            with self.subTest(servers=servers):
                with self.assertRaises(ValueError):
                    convert_oas3_to_oas2({"servers": servers})

    def test_defaults_servers_to_http_and_https(self):
        oas2 = convert_oas3_to_oas2({})
        self.assertEqual(oas2["schemes"], ["http", "https"])
        self.assertEqual(oas2["host"], "localhost")

    def test_rejects_unsupported_top_level_and_component_sections(self):
        with self.assertRaises(ValueError):
            convert_oas3_to_oas2({"webhooks": {}})
        with self.assertRaises(ValueError):
            convert_oas3_to_oas2({"components": {"headers": {}}})

    def test_preserves_top_level_vendor_extensions(self):
        self.assertEqual(convert_oas3_to_oas2({"x-custom": 1})["x-custom"], 1)


def hinted_doc():
    # Txn carries a hint and is the only way to reach Sig. Wrapper reaches Txn from a response.
    return {
        "components": {
            "schemas": {
                "Txn": {
                    "description": "A transaction.",
                    "type": "object",
                    "x-algorand-format": "SignedTransaction",
                    "properties": {"sig": {"$ref": "#/components/schemas/Sig"}},
                },
                "Sig": {"type": "object", "properties": {"s": {"type": "string"}}},
                "Wrapper": {
                    "type": "object",
                    "properties": {
                        "txn": {"$ref": "#/components/schemas/Txn", "description": "The txn.", "x-go-name": "T"},
                        "txns": {"type": "array", "items": {"$ref": "#/components/schemas/Txn"}},
                        "maybe": {"anyOf": [{"$ref": "#/components/schemas/Txn"}, {"type": "null"}], "description": "m"},
                    },
                },
                "Unused": {"type": "object", "properties": {}},
            },
            "responses": {"r": {"description": "ok", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Wrapper"}}}}},
        },
        "paths": {"/x": {"get": {"responses": {"200": {"$ref": "#/components/responses/r"}}}}},
    }


class OpaqueHintTest(unittest.TestCase):
    def test_inlines_hinted_refs(self):
        props = convert_oas3_to_oas2(hinted_doc())["definitions"]["Wrapper"]["properties"]
        self.assertEqual(props["txn"], {"type": "object", "x-algorand-format": "SignedTransaction", "description": "The txn."})
        self.assertEqual(props["txns"]["items"], {"type": "object", "x-algorand-format": "SignedTransaction"})
        self.assertEqual(
            props["maybe"],
            {"type": "object", "x-algorand-format": "SignedTransaction", "x-nullable": True, "description": "m"},
        )

    def test_drops_definitions_only_reachable_through_hinted_refs(self):
        definitions = convert_oas3_to_oas2(hinted_doc())["definitions"]
        self.assertNotIn("Txn", definitions)
        self.assertNotIn("Sig", definitions)
        self.assertIn("Wrapper", definitions)
        # A definition the input already left unreferenced is not affected.
        self.assertIn("Unused", definitions)

    def test_named_opaque_schema_stays_a_definition(self):
        oas2 = convert_oas3_to_oas2(hinted_doc(), named_opaque_schemas={"Txn"})
        props = oas2["definitions"]["Wrapper"]["properties"]
        self.assertEqual(props["txn"], {"$ref": "#/definitions/Txn", "description": "The txn."})
        self.assertEqual(props["maybe"], {"$ref": "#/definitions/Txn", "x-nullable": True, "description": "m"})
        self.assertEqual(
            oas2["definitions"]["Txn"],
            {"type": "object", "x-algorand-format": "SignedTransaction", "description": "A transaction."},
        )
        self.assertNotIn("Sig", oas2["definitions"])

    def test_rejects_named_opaque_schema_without_hint(self):
        with self.assertRaises(ValueError):
            convert_oas3_to_oas2(hinted_doc(), named_opaque_schemas={"Sig"})

    def test_untyped_schema_is_inlined_as_its_type(self):
        doc = hinted_doc()
        doc["components"]["schemas"]["Wrapper"]["properties"]["sig"] = {"$ref": "#/components/schemas/Sig", "description": "s"}
        oas2 = convert_oas3_to_oas2(doc, untyped_schemas={"Sig"})
        self.assertEqual(oas2["definitions"]["Wrapper"]["properties"]["sig"], {"type": "object", "description": "s"})
        self.assertNotIn("Sig", oas2["definitions"])

    def test_inlined_enum_schema_keeps_ref_siblings_only(self):
        doc = hinted_doc()
        doc["components"]["schemas"]["Kind"] = {
            "description": "schema doc",
            "enum": ["a", "b"],
            "type": "string",
            "x-enum-descriptions": ["A.", "B."],
            "x-enum-varnames": ["Alpha", "Beta"],
        }
        doc["components"]["schemas"]["Wrapper"]["properties"]["kind"] = {"$ref": "#/components/schemas/Kind", "description": "k"}
        doc["components"]["schemas"]["Wrapper"]["properties"]["kinds"] = {
            "items": {"$ref": "#/components/schemas/Kind"},
            "type": "array",
        }
        oas2 = convert_oas3_to_oas2(doc, inlined_enum_schemas={"Kind"})
        props = oas2["definitions"]["Wrapper"]["properties"]
        self.assertEqual(props["kind"], {"description": "k", "enum": ["a", "b"], "type": "string"})
        self.assertEqual(props["kinds"]["items"], {"enum": ["a", "b"], "type": "string"})
        self.assertNotIn("Kind", oas2["definitions"])

    def test_rejects_inlined_enum_schema_that_is_not_an_enum(self):
        for name in ("Wrapper", "Txn", "Missing"):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    convert_oas3_to_oas2(hinted_doc(), inlined_enum_schemas={name})

    def test_rejects_untyped_schema_with_hint_or_missing(self):
        for name in ("Txn", "Missing"):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    convert_oas3_to_oas2(hinted_doc(), untyped_schemas={name})

    def test_rejects_hinted_schema_without_type(self):
        doc = hinted_doc()
        del doc["components"]["schemas"]["Txn"]["type"]
        with self.assertRaises(ValueError):
            convert_oas3_to_oas2(doc)

    def test_rejects_semantic_siblings_on_hinted_ref(self):
        doc = hinted_doc()
        doc["components"]["schemas"]["Wrapper"]["properties"]["txn"]["readOnly"] = True
        with self.assertRaises(ValueError):
            convert_oas3_to_oas2(doc)

    def test_does_not_modify_input(self):
        doc = hinted_doc()
        convert_oas3_to_oas2(doc, named_opaque_schemas={"Txn"})
        self.assertEqual(doc, hinted_doc())


def integer_doc():
    return {
        "components": {
            "schemas": {
                "Ints": {
                    "type": "object",
                    "properties": {
                        "typed": {"type": "integer", "format": "uint64", "x-go-type": "basics.Round"},
                        "plain": {"type": "integer", "format": "uint64"},
                        "typed_string": {"type": "string", "format": "byte", "x-go-type": "string"},
                    },
                },
            },
        },
        "paths": {
            "/x": {
                "get": {
                    "parameters": [
                        {"name": "r", "in": "query", "schema": {"type": "integer", "format": "uint64", "x-go-type": "basics.Round"}},
                    ],
                    "responses": {"200": {"description": "ok"}},
                },
            },
        },
    }


class IntegerFormatTest(unittest.TestCase):
    def test_keeps_formats_by_default(self):
        oas2 = convert_oas3_to_oas2(integer_doc())
        self.assertEqual(oas2["definitions"]["Ints"]["properties"]["typed"]["format"], "uint64")
        self.assertEqual(oas2["paths"]["/x"]["get"]["parameters"][0]["format"], "uint64")

    def test_drops_formats_of_go_typed_integers(self):
        oas2 = convert_oas3_to_oas2(integer_doc(), go_typed_integer_formats=False)
        props = oas2["definitions"]["Ints"]["properties"]
        self.assertEqual(props["typed"], {"type": "integer", "x-go-type": "basics.Round"})
        self.assertEqual(props["plain"], {"type": "integer", "format": "uint64"})
        self.assertEqual(props["typed_string"]["format"], "byte")
        self.assertNotIn("format", oas2["paths"]["/x"]["get"]["parameters"][0])

    def test_does_not_modify_input(self):
        doc = integer_doc()
        convert_oas3_to_oas2(doc, go_typed_integer_formats=False)
        self.assertEqual(doc, integer_doc())


class OverrideTest(unittest.TestCase):
    def test_merges_and_removes_keys(self):
        oas2 = convert_oas3_to_oas2(hinted_doc(), overrides={
            "/definitions/Wrapper/properties/txns/items": {"type": "string", "format": "json"},
            "/definitions/Wrapper": {"type": None, "tags": ["private"]},
        })
        self.assertEqual(
            oas2["definitions"]["Wrapper"]["properties"]["txns"]["items"],
            {"type": "string", "format": "json", "x-algorand-format": "SignedTransaction"},
        )
        self.assertNotIn("type", oas2["definitions"]["Wrapper"])
        self.assertEqual(oas2["definitions"]["Wrapper"]["tags"], ["private"])

    def test_pointer_indexes_lists(self):
        oas2 = convert_oas3_to_oas2(integer_doc(), overrides={"/paths/~1x/get/parameters/0": {"format": "int64"}})
        self.assertEqual(oas2["paths"]["/x"]["get"]["parameters"][0]["format"], "int64")

    def test_rejects_missing_or_non_object_target(self):
        for pointer in ("/definitions/Missing", "/definitions/Wrapper/type", "/paths/~1x/get/parameters/1"):
            with self.subTest(pointer=pointer):
                with self.assertRaises(ValueError):
                    convert_oas3_to_oas2(hinted_doc(), overrides={pointer: {"description": "d"}})

    def test_rejects_override_that_changes_nothing(self):
        for keys in ({"type": "object"}, {"missing": None}):
            with self.subTest(keys=keys):
                with self.assertRaises(ValueError):
                    convert_oas3_to_oas2(hinted_doc(), overrides={"/definitions/Wrapper": keys})

    def test_rejects_removal_of_missing_key(self):
        with self.assertRaises(ValueError):
            convert_oas3_to_oas2(hinted_doc(), overrides={"/definitions/Wrapper": {"tags": ["private"], "missing": None}})

if __name__ == "__main__":
    unittest.main()
