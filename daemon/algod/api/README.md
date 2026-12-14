# Readme

# V2 Endpoint
With the V2 REST API we started using a design driven process.

The API is defined using [OpenAPI 3.1](https://spec.openapis.org/oas/v3.1.0) in **algod.oas3.yml**. The file is kept in canonical JSON form (2-space indent, sorted keys, raw UTF-8, trailing newline), which is valid YAML 1.2, so that spec edits produce readable diffs. It keeps the `.yml` extension for consumers that already reference the path; run `make -C daemon/algod/api fmt-spec` after editing it by hand, since `TestOpenAPISpecValidity` rejects any other formatting.

## Updating the V2 REST API

1. Document your changes by editing **algod.oas3.yml**
2. Regenerate **algod.oas2.json** and the Go endpoints/models by running **make generate**.
3. Update the implementation in **server/v2/handlers.go**. It is sometimes useful to consult **generated/\*/\*/routes.go** to make sure the handler properly implements **ServerInterface**.

The OAS 3.1 to 2.0 conversion is done by `oas3to2.py`, which cannot represent OAS 3.1-only constructs such as real type unions, `oneOf`/`anyOf`, tuple and conditional schema keywords, unnamed `#/components/` sections, or semantic `$ref` siblings. It fails the build for constructs whose loss would change validation or generated client behavior instead of silently dropping them. Union types that only add `null` are emitted as `x-nullable: true`. The only supported `anyOf` form is a nullable reference, `anyOf: [{$ref: ...}, {type: "null"}]`, which is emitted as the `$ref` with an `x-nullable: true` sibling; put any `description` next to the `anyOf`, since oapi-codegen uses it for the generated field comment. Annotation and codegen-hint keywords (`deprecated`, `examples`, `writeOnly`, ...) are dropped.

### Adding a new V2 API
When adding a new endpoint to the V2 APIs, you will need to add `tags` to the path. The tags are a way of separating our
APIs into groups--the motivation of which is to more easily be able to conditionally enable and/or disable groups of
endpoints based on the use case for the node.

Each API in `algod.oas3.yml`, except for some pre-existing `common` APIs, should have two tags.
1. Either `public` or `private`. This controls the type of authentication used by the API--the `public` APIs use the
`algod.token` token, while the `private` APIs use the admin token, found in `algod.admin.token` within the algod data
directory.
2. The type, or group, of API. This is currently `participating`, `nonparticipating`, `data`, or `experimental`, but
may expand in the future to encompass different sets of APIs. Additional APIs should be added to one of the existing
sets of tags based on its use case--unless you intend to create a new group in which case you will need to additionally
ensure your new APIs are registered.

For backwards compatibility, the default set of APIs registered will always be `participating` and `nonparticipating`
APIs.

The current set of API groups and some rough descriptions of how to think about them:
* `participating`
  * APIs used in forming blocks/transactions and generally advancing the chain. Things which use the txn pool,
participation keys, the agreement service, etc.
* `nonparticipating`
  * Generally available APIs used to do things such as fetch data. For example, GetGenesis, GetBlock, Catchpoint Catchup, etc.
* `data`
  * A special set of APIs which require manipulating the node state in order to provide additional data about the node state
at some predefined granularity. For example, SetSyncRound and GetLedgerStateDelta used together control and expose StateDelta objects
containing per-round ledger differences that get compacted when actually written to the ledger DB.
* `experimental`
  * APIs which are still in development and not ready to be generally released.

## What codegen tool is used?

We found that [oapi-codegen](https://github.com/deepmap/oapi-codegen)
produced the cleanest code, and had an easy to work with codebase. We
initially forked it in `algorand/oapi-codegen` but found that features
we added are now available in the upstream repo, so have migrated
back.

## Why do we have algod.oas2.json and algod.oas3.yml?

**algod.oas3.yml** (OpenAPI 3.1) is the source of truth. We keep **algod.oas2.json** (OpenAPI 2.0) for backwards compatibility with legacy clients, SDK generators, and `GET /swagger.json`. **algod.oas2.json** is generated locally from **algod.oas3.yml** by `oas3to2.py` when running `make generate`. OAS 2.0 forbids sibling keys next to `$ref`, so `$ref` siblings are dropped in the generated 2.0 spec; this includes `x-go-name` codegen hints. The exceptions are `x-nullable`, which marks a nullable reference, and a `description` next to a schema or response `$ref`, which SDK generators use as the field's documentation, as the legacy 2.0 spec did. Constructs whose loss would change validation (unions, combinators, tuple/conditional keywords, unsupported `#/components/` references, media types with different schemas) fail the conversion instead of being silently lost.

The 3.1 spec describes protocol structures such as `Block`, `SignedTransaction`, and `LedgerStateDelta` in full, and algod's Go types are generated from those schemas. A Go struct that embeds another, such as `transactions.SignedTxnInBlock` embedding `SignedTxn` and `ApplyData`, or `transactions.Transaction` embedding `Header` (`TransactionHeader`) and each type's fields (`PaymentTxnFields` and so on), is described with `allOf` over the embedded structs' schemas, which encode flattened into the outer object; oapi-codegen merges them into one model. An `x-go-name` next to an `allOf` `$ref` names the embedded member for SDK generators. SDK generators instead map the `x-algorand-format` hint on these schemas to hand-written SDK types, so the 2.0 spec keeps them opaque, as the legacy 2.0 spec did: a `$ref` to a schema carrying `x-algorand-format` becomes an inline schema with only its `type`, the hint, and the `description` written next to the `$ref` (plus `x-nullable` for a nullable reference). Schemas listed in `ALGOD_NAMED_OPAQUE_SCHEMAS` (`LedgerStateDelta`) instead stay named definitions reduced to that opaque form. Definitions that are then unreachable, such as `SignedTransactionInBlock` and the `*Delta` schemas, are left out of the 2.0 spec. Schemas listed in `ALGOD_UNTYPED_SCHEMAS` (`SourceMap`) carry no hint but are inlined the same way as an untyped `object`, as the legacy 2.0 spec described them. References to the enum schemas listed in `ALGOD_INLINED_ENUM_SCHEMAS` are inlined too, without the schema's own `description`, `x-enum-descriptions`, and `x-enum-varnames`, since the legacy 2.0 spec declared those enums inline.

The 2.0 spec is consumed by SDK generators, so it keeps the legacy 2.0 spec's shapes wherever a difference would change generated SDK types, fields, enums, or models:

* Integers with `x-go-type` have no `format`, because the legacy spec left it off them and SDK generators map `format: uint64` to a wider type (`BigInteger` in Java).
* `ALGOD_LEGACY_OVERRIDES` sets or removes keys at JSON pointers in the 2.0 output for the remaining differences: a few legacy descriptions and types (such as simulate request transactions being `type: string, format: json`), integer formats that do not follow the rule above, an `enum` the legacy spec did not have, and the `tags: ["private"]` that keep SDK generators from emitting models used only by private endpoints. An override that no longer changes its target fails the conversion instead of lingering.

The 2.0 paths are emitted in the 3.1 spec's sorted order, which sets the method order of generated SDK clients.

## Encoding hints

Some values encode differently in JSON and msgpack, which the JSON Schema types alone cannot describe. The 3.1 spec marks them for client generators that read it directly:

* `x-algorand-format: Address` marks a string holding an account address: base32 with a checksum in JSON. Protocol structures encode a `basics.Address` as its 32 raw bytes in msgpack.
* `x-algorand-format: BlockHash` marks a `bookkeeping.BlockHash`: `blk-` followed by base32 in JSON, and 32 raw bytes in msgpack.
* `x-algorand-format: Digest` marks a `crypto.Digest` or `transactions.Txid`, a SHA-512/256 digest such as a genesis hash or a group ID: base64 in JSON (so the property keeps `format: byte`), and 32 raw bytes in msgpack. On a path parameter, such as a transaction ID, it is the digest's base32 text form. It lets SDKs give these values a type of their own rather than plain bytes or strings.
* `x-algorand-format: OnCompletion` marks a `transactions.OnCompletion`, an integer whose values name an application call's action. Its `enum` lists the values, `x-enum-varnames` their names (the Go constants' names without `OC`, such as `NoOp`), and `x-enum-descriptions` what each does, so that SDKs can give them names. Consensus can add values, so an SDK should keep a value it does not list rather than fail to decode it. `TestOpenAPIProtocolHints` checks the lists against the Go constants.
* `x-algorand-consensus: true` marks the protocol structures fixed by consensus: `Block`, `BlockCertificate`, and `SignedTransaction`. Their encoding can only gain fields, since nodes must keep decoding old blocks, so SDKs can treat them, and every schema they reference, as stable types of their own, separate from the REST API. A node's own structures, such as `LedgerStateDelta`, are not marked, since their encoding can change. `TestOpenAPIProtocolHints` checks which schemas carry the marker.
* `x-algorand-exclusive` marks a set of properties of which a valid structure sets at most one, so that SDKs can represent them as one optional field holding a tagged union. `kinds` references a string enum whose values are the properties' keys and whose `x-enum-descriptions` describe them, `name` names the union, and `description` describes it. A string enum's `x-enum-varnames`, if it has them, name the union's cases. `SignedTransaction` carries it for its signature, with `kinds` referencing `SigType`: a node rejects a transaction with more than one of `sig`, `msig`, `lsig`, and `pqsig`, and accepts one with none only for a state proof transaction. `LogicSignature` carries it for its delegation signature (`LogicSigDelegationType`), and `ResourceRef` for the resource an access list entry references (`ResourceRefType`, whose keys are single letters, so its `x-enum-varnames` name them). `TestOpenAPIExclusiveProperties` checks which schemas carry it and that its kinds are their properties.
* `x-algorand-tagged` marks a structure whose `tag` property, which references an enum, decides which of its other properties are used, so that SDKs can represent it as a tagged union. `variants` lists, for each of the enum's values, the properties that value uses, or the `allOf` part (`schema`) whose fields it uses; the enum's `x-enum-varnames` and `x-enum-descriptions` name and describe the variants. Without a `name`, the schema itself is the union, and the tag and the variants' properties are all of its properties. `ValueDelta` carries it, with `at` referencing `DeltaAction`: `SetBytes` uses `bs`, `SetUint` uses `ui`, and `Delete` uses neither. With a `name`, the union is one member of the structure, named by `field`, beside the properties and parts that no variant uses, and `description` describes it. `Transaction` carries it, with `type` referencing `TransactionType`: each type uses its `allOf` part, such as `PaymentTxnFields`, and a heartbeat uses `hb`, while `TransactionHeader` is shared; a node rejects a transaction with fields of another type (`WellFormed`). An SDK should keep a structure whose tag it does not list, with all of its properties, rather than fail to decode it. `TestOpenAPITaggedUnions` checks which schemas carry it and that its variants match the enum and the properties.
* `x-algorand-key-format` gives the Go key type of a map (`additionalProperties`). JSON object keys are always strings, while msgpack keeps the Go type: `uint64` (decimal strings in JSON), `string` (a Go string, which may hold arbitrary bytes), `bytes` (a byte array, such as a digest), or `object` (a struct).
* `x-algorand-byte-length` gives the length of a Go byte array, such as the 32 bytes of a transaction's `lx` (lease) or an asset's `am` (metadata hash), so that SDKs can give it a fixed-size type. `TestOpenAPIProtocolHints` checks it against the Go type.
* `x-algorand-zero-is-none: true` marks a property of a protocol structure whose zero value means that it is unset, such as `rekey`, `close`, `aclose`, `asnd` (a clawback's sender), an asset's `m`, `r`, `f`, and `c`, `grp`, `lx`, `sgnr`, and the `apid` and `caid` that `ApplyData` reports. The canonical encoding omits a zero value, so it cannot tell an unset field from its zero value; SDKs can represent such a property as optional, decoding the zero value as unset and never encoding it. Properties whose zero value is a meaningful value, such as `amt`, or is only absent because a block elides it, such as a transaction's `gh` in a block, are not marked. `TestOpenAPIProtocolHints` checks that only byte arrays (such as addresses and digests) and integers carry it.

`TestOpenAPIProtocolHints` checks these hints against the Go types of the protocol and node structs. The address hints on REST models and the digest hints on parameters, where the legacy 2.0 spec had plain strings, are removed from **algod.oas2.json** by `ALGOD_LEGACY_OVERRIDES`, since SDK generators map the hints to types of their own.

Responses list `application/msgpack` only when the msgpack body has the documented schema, and only those endpoints offer `msgpack` in their `format` parameter (`ResponseFormat`). The account information endpoints accept `format=msgpack` but then return `basics.AccountData` (`ledgercore.AccountData` with `exclude=all`), `AccountAssetModel`, or `AccountApplicationModel`, and the transaction proof endpoint responds with JSON whatever the format, so their responses document JSON only and their `format` parameter is `JsonResponseFormat`. `ALGOD_LEGACY_OVERRIDES` restores the shared `format` parameter on them in **algod.oas2.json**.

## Enums

Every enum is a named component schema, such as `TransactionType`, `OnCompletion`, `SigType`, or `AccountStatus`, rather than inline in a property or parameter, so that SDK generators give each one the same name. String enums document their values with `x-enum-descriptions`, in `enum` order, as `OnCompletion` does with `x-enum-varnames` for its integer values. Consensus and new node versions can add values, so an SDK should keep a value it does not list rather than fail to decode it. `TestOpenAPIEnumsInSync` checks the values of `TransactionType` (and its `x-enum-varnames`, the protocol constants' names without `Tx`), `AccountStatus`, `SigType`, `LogicSigDelegationType`, `ResourceRefType`, and `DeltaAction` against the Go definitions.
