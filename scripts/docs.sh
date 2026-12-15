#!/bin/sh
# Generates docs/ for the Terraform and OpenTofu registries from the provider's
# schema and examples/, after checking the examples against the schema. Run it
# in the provider's directory with Go and OpenTofu on the PATH:
#
#   nix develop ..#tfacc -c ./scripts/docs.sh
#
# tfplugindocs would otherwise download Terraform, so the schema comes from
# OpenTofu with a development override.
set -eu

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

go build -o "$work/bin/terraform-provider-keystile" .
cat > "$work/tofurc" <<TOFURC
provider_installation {
  dev_overrides {
    "registry.opentofu.org/getkeystile/keystile" = "$work/bin"
  }
  direct {}
}
TOFURC
mkdir "$work/config"
cat > "$work/config/main.tf" <<'TF'
terraform {
  required_providers {
    keystile = {
      source = "getkeystile/keystile"
    }
  }
}
TF
TF_CLI_CONFIG_FILE="$work/tofurc" tofu -chdir="$work/config" providers schema -json \
  | sed 's|"registry.opentofu.org/getkeystile/keystile"|"keystile"|' > "$work/schema.json"

# The examples together make one configuration, which must be valid.
mkdir "$work/examples"
for f in examples/provider/*.tf examples/*/*/*.tf; do
  cp "$f" "$work/examples/$(echo "$f" | tr / _)"
done
TF_CLI_CONFIG_FILE="$work/tofurc" tofu -chdir="$work/examples" validate -no-color

go tool tfplugindocs generate --provider-name keystile --providers-schema "$work/schema.json"
go tool tfplugindocs validate --provider-name keystile --providers-schema "$work/schema.json"
