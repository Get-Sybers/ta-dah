// Command tadah is the native Go executor for ta-dah (see core/SPEC.md).
package main

import (
	"os"

	"github.com/Get-Sybers/ta-dah/executors/go/internal/tadah"
)

func main() {
	os.Exit(tadah.Run(os.Args[1:], os.Stdout, os.Stderr))
}
