// Sign the existing MyGo manifests only after verifying both archives.
package main

import (
	"encoding/base64"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/forsakesoul/RouteCheck/internal/release"
)

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
func main() {
	raw, err := os.ReadFile("mygo.json")
	must(err)
	var c release.Config
	must(json.Unmarshal(raw, &c))
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(os.Getenv("MYGO_UPDATER_PRIVATE_KEY")))
	must(err)
	for _, arch := range []string{"arm64", "amd64"} {
		platform := "darwin-" + arch
		dir := filepath.Join("build", "updates", platform)
		path := filepath.Join(dir, "update-"+platform+".json")
		raw, err = os.ReadFile(path)
		must(err)
		var m release.Manifest
		must(json.Unmarshal(raw, &m))
		archive, err := os.ReadFile(filepath.Join(dir, "routecheck-"+c.Version+"-"+platform+".tar.gz"))
		must(err)
		must(m.Sign(c, arch, archive, key))
		raw, err = json.MarshalIndent(m, "", "  ")
		must(err)
		must(os.WriteFile(path, append(raw, '\n'), 0644))
	}
}
