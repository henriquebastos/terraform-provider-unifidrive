// Command terraform-provider-unifidrive is an OpenTofu/Terraform provider for
// the shared drives and NFS permissions of a UniFi Drive NAS, driven through
// the private (undocumented) API of the UniFi Drive web application.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/provider"
)

// Set at build time by goreleaser or GNUmakefile:
//
//	-ldflags "-X main.version=0.1.0 -X main.commit=abc1234"
var (
	version = "dev"
	commit  = ""
)

const defaultAddress = "registry.opentofu.org/henriquebastos/unifidrive"

func main() {
	var debug bool
	var address string
	var showVersion bool
	flag.BoolVar(&debug, "debug", false, "set to true to run the provider with support for debuggers like delve")
	flag.StringVar(&address, "address", defaultAddress, "provider registry address used in debug mode")
	flag.BoolVar(&showVersion, "version", false, "print provider version and exit")
	flag.Parse()

	if showVersion {
		if commit != "" {
			fmt.Printf("terraform-provider-unifidrive %s (%s)\n", version, commit)
		} else {
			fmt.Printf("terraform-provider-unifidrive %s\n", version)
		}
		return
	}

	opts := providerserver.ServeOpts{
		Address: address,
		Debug:   debug,
	}

	if err := providerserver.Serve(context.Background(), provider.New(version), opts); err != nil {
		log.Fatal(err.Error())
	}
}
