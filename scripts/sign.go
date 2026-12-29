// Sign the existing MyGo manifests only after verifying both archives.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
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
	rehash := flag.Bool("rehash", false, "recompute archive size, sha256 and archive signature")
	flag.Parse()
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
		if *rehash {
			if len(key) != ed25519.PrivateKeySize {
				log.Fatal("invalid ed25519 private key")
			}
			sum := sha256.Sum256(archive)
			m.Size = int64(len(archive))
			m.SHA256 = hex.EncodeToString(sum[:])
			m.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, sum[:]))
		}
		must(m.Sign(c, arch, archive, key))
		raw, err = json.MarshalIndent(m, "", "  ")
		must(err)
		must(os.WriteFile(path, append(raw, '\n'), 0644))
	}
}
