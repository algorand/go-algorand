GEN := \
 protocol.oas3.yml \
 algod.oas3.yml \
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

# Regenerate protocol.oas3.yml from the Go protocol types and protocolspec/metadata.json.
protocol-spec:
	go run ./protocolspec -meta protocolspec/metadata.json -protocol protocol.oas3.yml

.DELETE_ON_ERROR:

OAPI := go run github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@v2.8.1

# Generate protocol.oas3.yml from Go protocol structs + hand-written metadata overlay.
protocol.oas3.yml: protocolspec/main.go protocolspec/metadata.json Makefile
	go run ./protocolspec -meta protocolspec/metadata.json -protocol $@

# Combine the hand-maintained REST spec with the generated protocol schemas into algod.oas3.yml.
algod.oas3.yml: algod.rest.oas3.yml protocol.oas3.yml protocolspec/main.go Makefile
	jq < algod.rest.oas3.yml > /dev/null  # fail with a nice explanation if json is malformed
	! grep '"type": "number"' algod.rest.oas3.yml  # Don't use the number type. Use integer (and format uint64 usually)
	go run ./protocolspec -rest algod.rest.oas3.yml -protocol protocol.oas3.yml -out $@

# Pattern rule for all routes.go generation (generated from the REST spec so protocol structs stay out of model/types.go).
%/routes.go: %/routes.yml algod.rest.oas3.yml Makefile
	$(OAPI) -config $< algod.rest.oas3.yml

# Only one types.go, but it's still more succinct to use a pattern.
%/types.go: %/types.yml algod.rest.oas3.yml Makefile
	$(OAPI) -config $< algod.rest.oas3.yml

# Generate the legacy OpenAPI 2.0 spec locally from the combined OpenAPI 3.1 spec.
# Makefile is included as a dependency on all generated targets so everything rebuilds when build rules change.
algod.oas2.json: algod.oas3.yml oas3to2.py Makefile
	jq < $< > /dev/null  # fail with a nice explanation if json is malformed
	! grep '"type": "number"' $<  # Don't use the number type. Use integer (and format uint64 usually)
	python3 oas3to2.py < $< > $@

# Reformat hand-maintained spec files as canonical JSON after editing them by hand.
fmt-spec:
	go run ./protocolspec -fmt algod.rest.oas3.yml
	go run ./protocolspec -fmt protocolspec/metadata.json

clean:
	rm -rf $(GEN)
