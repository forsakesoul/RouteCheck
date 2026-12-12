// Package release defines the signing contract shared by packaging and the client.
package release

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
)

const MaxSize = 128 << 20

var Invalid = errors.New("更新签名、平台或来源不匹配")
var stable = regexp.MustCompile("^(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)$")

type Config struct {
	Identifier, Version string
	Updates             struct {
		GitHub    string
		PublicKey []byte
	}
}

func (c Config) Base() string { return "https://github.com/" + c.Updates.GitHub + "/releases/" }

type Manifest struct {
	Version           string `json:"version"`
	Notes             string `json:"notes"`
	Date              string `json:"date"`
	URL               string `json:"url"`
	Size              int64  `json:"size"`
	Signature         string `json:"signature"`
	Platform          string `json:"platform"`
	SHA256            string `json:"sha256"`
	ManifestSignature string `json:"manifestSignature,omitempty"`
}

// Domain separation prevents archive signatures from being reused as manifest signatures.
func (m Manifest) message() []byte {
	m.ManifestSignature = ""
	raw, _ := json.Marshal(m)
	return append([]byte("RouteCheck manifest v1\n"), raw...)
}

func (m Manifest) Verify(c Config, arch string) error {
	sig, err := base64.StdEncoding.DecodeString(m.ManifestSignature)
	want := fmt.Sprintf("%sdownload/v%s/routecheck-%s-darwin-%s.tar.gz", c.Base(), m.Version, m.Version, arch)
	if err != nil || len(c.Updates.PublicKey) != ed25519.PublicKeySize || !ed25519.Verify(c.Updates.PublicKey, m.message(), sig) ||
		!stable.MatchString(m.Version) || m.Platform != "darwin-"+arch || m.URL != want || m.Size <= 0 || m.Size > MaxSize {
		return Invalid
	}
	return nil
}

func (m Manifest) VerifyArchive(c Config, digest []byte) error {
	sig, err := base64.StdEncoding.DecodeString(m.Signature)
	if err != nil || len(c.Updates.PublicKey) != ed25519.PublicKeySize || len(digest) != sha256.Size || m.SHA256 != hex.EncodeToString(digest) || !ed25519.Verify(c.Updates.PublicKey, digest, sig) {
		return Invalid
	}
	return nil
}

func (m *Manifest) Sign(c Config, arch string, archive, key []byte) error {
	if len(key) != ed25519.PrivateKeySize || m.Version != c.Version || m.Size != int64(len(archive)) {
		return Invalid
	}
	sum := sha256.Sum256(archive)
	m.SHA256 = hex.EncodeToString(sum[:])
	m.Platform = "darwin-" + arch
	if err := m.VerifyArchive(c, sum[:]); err != nil {
		return err
	}
	m.ManifestSignature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, m.message()))
	return m.Verify(c, arch)
}
