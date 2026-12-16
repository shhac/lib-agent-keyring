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

// maxParts bounds a secret at about 4 MB, and with it every loop over parts:
// a manifest is data read back from the keychain, and is not trusted to say
// how long to keep going.
const maxParts = 4096

var (
	errReservedValue = errors.New("the secret has the form this library keeps for its own bookkeeping")
	errTooLong       = errors.New("the secret is too long to store")
	errNameTooLong   = errors.New("service and account names leave no room for the secret")
)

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
	count, sum, found := strings.Cut(rest, ":")
	if !found || !isChecksum(sum) {
		return manifest{}, false
	}
	parts, err := strconv.ParseUint(count, 10, 16)
	if err != nil || parts < 1 || parts > maxParts || strconv.FormatUint(parts, 10) != count {
		return manifest{}, false
	}
	return manifest{parts: int(parts), checksum: sum}, true
}

func checksum(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

func isChecksum(s string) bool {
	decoded, err := hex.DecodeString(s)
	return err == nil && len(decoded) == sha256.Size && s == strings.ToLower(s)
}

func (b *securityBackend) partsService() string { return b.service + ".parts" }

func partAccount(account string, index int) string {
	return account + "/" + strconv.Itoa(index)
}

func (b *securityBackend) setInParts(account, secret string) error {
	parts, err := b.cut(account, secret)
	if err != nil {
		return keyringErr("store secret", b.service, account, "", err)
	}
	for i, part := range parts {
		if err := b.add(b.partsService(), partAccount(account, i), part); err != nil {
			return err
		}
	}
	b.deleteParts(account, len(parts))
	return b.add(b.service, account, manifest{parts: len(parts), checksum: checksum(secret)}.String())
}

// cut is the secret's base64 text in stretches that each fit one command.
func (b *securityBackend) cut(account, secret string) ([]string, error) {
	// The command carries a part as hex, two characters for each of its own.
	// The widest index is allowed for, so every part is cut to one size.
	room := maxScriptLine - len(addCommand(b.partsService(), partAccount(account, maxParts), ""))
	size := room / 2
	if size < 64 {
		return nil, errNameTooLong
	}
	text := base64.StdEncoding.EncodeToString([]byte(secret))
	if len(text) > size*maxParts {
		return nil, errTooLong
	}
	parts := make([]string, 0, len(text)/size+1)
	for start := 0; start < len(text); start += size {
		parts = append(parts, text[start:min(start+size, len(text))])
	}
	return parts, nil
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

// deleteParts removes an account's parts numbered from and up. Parts are
// numbered without gaps, so the first one missing ends it; no manifest is
// consulted, so parts a stopped write left with no manifest go too. Nothing is
// reported: a part left behind is unreachable, and deleteAll sweeps it up.
func (b *securityBackend) deleteParts(account string, from int) {
	for i := from; i < maxParts; i++ {
		if _, err := b.run("delete-generic-password", "-s", b.partsService(), "-a", partAccount(account, i)); err != nil {
			return
		}
	}
}
