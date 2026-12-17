GEN := \
 algod.oas2.json \
 server/v2/generated/nonparticipating/public/routes.go \
 server/v2/generated/nonparticipating/private/routes.go \
 server/v2/generated/participating/public/routes.go \
 server/v2/generated/participating/private/routes.go \
 server/v2/generated/data/routes.go \
 server/v2/generated/experimental/routes.go \
 server/v2/generated/model/types.go

all:	$(GEN)

.PHONY: generate fmt-spec protocol-spec clean

# `make generate` exists because the old Makefile was written in a way
# that presumed oapi-codegen was already installed. CI used `make
# generate` to install it first.  Now `go run` makes everything work
# no matter what.  We could move to `go tool` later, if we want the
# versioning to be controlled in go.mod instead of here.
generate: protocol-spec
	$(MAKE) all

# Update the protocol structure schemas in algod.oas3.yml from the Go types by reflection,
# preserving descriptions and other hand-written schema metadata.
protocol-spec:
	go run ./protocolspec -spec algod.oas3.yml

.DELETE_ON_ERROR:

OAPI := go run github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@v2.8.1

# Pattern rule for all routes.go generation
%/routes.go: %/routes.yml algod.oas3.yml Makefile
	$(OAPI) -config $< algod.oas3.yml

# Only one types.go, but it's still more succinct to use a pattern
%/types.go: %/types.yml algod.oas3.yml Makefile
	$(OAPI) -config $< algod.oas3.yml

# Generate the legacy OpenAPI 2.0 spec locally from the OpenAPI 3.1 source of truth.
# Makefile is included as a dependency on all generated targets so everything rebuilds when build rules change.
algod.oas2.json:	algod.oas3.yml oas3to2.py Makefile
	jq < $< > /dev/null  # fail with a nice explanation if json is malformed
	! grep '"type": "number"' $<  # Don't use the number type. Use integer (and format uint64 usually)
	python3 oas3to2.py < $< > $@

# Reformat algod.oas3.yml as canonical JSON after editing it by hand. TestOpenAPISpecValidity
# enforces this formatting, since it keeps spec diffs readable.
fmt-spec:
	python3 canonicalize.py algod.oas3.yml

clean:
	rm -rf $(GEN)
