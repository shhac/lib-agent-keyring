//go:build darwin

package keyring

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
)

// A secret too long for one `security -i` command (about 2 KB; an OAuth
// session with a refresh token is often more) is stored in parts.
//
// The parts are items under a service of their own, "<service>.parts", with
// accounts "<account>/0", "<account>/1", …, each holding a stretch of the
// secret's base64 form: text, so a part reads back exactly however the secret
// was cut. The item under the real service and account then holds a manifest
// naming how many parts there are and the SHA-256 of the whole secret.
//
// The manifest is written last, so it is what commits a write. A write that
// stops part-way leaves a manifest whose checksum does not match the parts,
// and that reads as "not found", never as a secret that is half one value and
// half another.

const manifestPrefix = "lib-agent-keyring:parts:1:"

type manifest struct {
	parts    int
	checksum string
}

func (m manifest) String() string {
	return manifestPrefix + strconv.Itoa(m.parts) + ":" + m.checksum
}

func parseManifest(value string) (manifest, bool) {
	rest, found := strings.CutPrefix(value, manifestPrefix)
	if !found {
		return manifest{}, false
	}
	count, checksum, found := strings.Cut(rest, ":")
	parts, err := strconv.Atoi(count)
	if !found || err != nil || parts < 1 || len(checksum) != sha256.Size*2 {
		return manifest{}, false
	}
	return manifest{parts: parts, checksum: checksum}, true
}

func checksum(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

func (b *securityBackend) partsService() string { return b.service + ".parts" }

func partAccount(account string, index int) string {
	return account + "/" + strconv.Itoa(index)
}

var errNameTooLong = errors.New("service and account names leave no room for the secret")

func (b *securityBackend) setInParts(account, secret string, before int) error {
	text := base64.StdEncoding.EncodeToString([]byte(secret))
	size, err := b.partSize(account)
	if err != nil {
		return keyringErr("store secret", b.service, account, "", err)
	}

	count := 0
	for start := 0; start < len(text); start += size {
		part := text[start:min(start+size, len(text))]
		name := partAccount(account, count)
		line, err := addCommand(b.partsService(), name, part)
		if err != nil {
			return keyringErr("store secret", b.service, account, "", err)
		}
		if err := b.runAdd(b.partsService(), name, line, part); err != nil {
			return err
		}
		count++
	}
	b.deleteParts(account, count, before)

	head := manifest{parts: count, checksum: checksum(secret)}.String()
	line, err := addCommand(b.service, account, head)
	if err != nil {
		return keyringErr("store secret", b.service, account, "", err)
	}
	return b.runAdd(b.service, account, line, head)
}

// partSize is how much base64 text fits in one part's command. The command
// carries it as hex, two characters each. The widest index is allowed for, so
// every part of one secret is cut to the same size.
func (b *securityBackend) partSize(account string) (int, error) {
	empty, err := addCommand(b.partsService(), partAccount(account, 99999), "")
	if err != nil {
		return 0, err
	}
	size := (maxScriptLine - len(empty)) / 2
	if size < 64 {
		return 0, errNameTooLong
	}
	return size, nil
}

func (b *securityBackend) joinParts(account string, m manifest) (string, bool) {
	var text strings.Builder
	for i := range m.parts {
		part, ok := b.find(b.partsService(), partAccount(account, i))
		if !ok {
			return "", false
		}
		text.WriteString(part)
	}
	secret, err := base64.StdEncoding.DecodeString(text.String())
	if err != nil || checksum(string(secret)) != m.checksum {
		return "", false
	}
	return string(secret), true
}

// partCount is how many parts the stored secret is in: none when it is one
// item, or when there is nothing stored.
func (b *securityBackend) partCount(account string) int {
	value, ok := b.find(b.service, account)
	if !ok {
		return 0
	}
	m, _ := parseManifest(value)
	return m.parts
}

// deleteParts removes an account's parts numbered from..until-1. Nothing is
// reported: a part left behind is unreachable without its manifest, and
// deleteAll sweeps it up.
func (b *securityBackend) deleteParts(account string, from, until int) {
	for i := from; i < until; i++ {
		_, _ = b.run("delete-generic-password", "-s", b.partsService(), "-a", partAccount(account, i))
	}
}
