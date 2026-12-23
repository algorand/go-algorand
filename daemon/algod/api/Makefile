SPECS := \
 protocol.oas3.yml \
 algod.oas3.yml \
 algod.oas2.json

GEN := \
 server/v2/generated/nonparticipating/public/routes.go \
 server/v2/generated/nonparticipating/private/routes.go \
 server/v2/generated/participating/public/routes.go \
 server/v2/generated/participating/private/routes.go \
 server/v2/generated/data/routes.go \
 server/v2/generated/experimental/routes.go \
 server/v2/generated/model/types.go

all: specs $(GEN)

.PHONY: all generate specs fmt-spec clean

# `make generate` exists because the old Makefile was written in a way
# that presumed oapi-codegen was already installed. CI used `make
# generate` to install it first.  Now `go run` makes everything work
# no matter what.  We could move to `go tool` later, if we want the
# versioning to be controlled in go.mod instead of here.
generate: all

.DELETE_ON_ERROR:

OAPI := go run github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@v2.8.1
SPECGEN := go run ./specgen

# Generate protocol.oas3.yml, algod.oas3.yml, and algod.oas2.json in one pass.
# specgen only rewrites files whose contents changed.
specs:
	jq < algod.rest.oas3.yml > /dev/null  # fail with a nice explanation if json is malformed
	! grep '"type": "number"' algod.rest.oas3.yml  # Don't use the number type. Use integer (and format uint64 usually)
	$(SPECGEN) -meta specgen/metadata.json -rest algod.rest.oas3.yml -protocol protocol.oas3.yml -oas3 algod.oas3.yml -oas2 algod.oas2.json

# Pattern rule for all routes.go generation (generated from the REST spec so protocol structs stay out of model/types.go).
%/routes.go: %/routes.yml algod.rest.oas3.yml Makefile
	$(OAPI) -config $< algod.rest.oas3.yml

# Only one types.go, but it's still more succinct to use a pattern.
%/types.go: %/types.yml algod.rest.oas3.yml Makefile
	$(OAPI) -config $< algod.rest.oas3.yml

# Reformat hand-maintained spec files as canonical JSON after editing them by hand.
fmt-spec:
	$(SPECGEN) -fmt algod.rest.oas3.yml
	$(SPECGEN) -fmt specgen/metadata.json

clean:
	rm -rf $(SPECS) $(GEN)
