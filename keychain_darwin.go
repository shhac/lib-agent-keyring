//go:build darwin

package keyring

import (
	"encoding/hex"
	"errors"
	"os/exec"
	"strings"
)

// newBackend selects the macOS backend: the `security` CLI, unchanged from the
// pre-seam implementation so existing keychain items (raw, un-encoded values)
// stay readable.
func newBackend(service string) backend {
	return &securityBackend{
		service: service, run: runSecurity, runScript: runSecurityScript, state: defaultKeychainStatus,
	}
}

// securityBackend stores secrets in the macOS login keychain via the `security`
// CLI, keyed by service + account. run and runScript are overridable in tests.
type securityBackend struct {
	service string
	run     func(args ...string) (string, error)
	// runScript feeds one command line to `security -i` on stdin, for the one
	// call whose arguments must not appear in the process list.
	runScript func(line string) (string, error)
	state     func() Status
}

func (b *securityBackend) available() bool { return true }

// status is the default keychain's, which `security` writes to and searches
// first. A locked one would make every call below raise an unlock prompt.
func (b *securityBackend) status() Status { return b.state() }

func hostStatus() Status { return defaultKeychainStatus() }

func (b *securityBackend) get(account string) (string, bool) {
	v, ok := b.find(b.service, account)
	if !ok {
		return "", false
	}
	if manifest, split := parseManifest(v); split {
		return b.joinParts(account, manifest)
	}
	return v, true
}

func (b *securityBackend) find(service, account string) (string, bool) {
	v, err := b.run("find-generic-password", "-s", service, "-a", account, "-w")
	if err != nil || v == "" {
		return "", false
	}
	return v, true
}

// set writes the secret without putting it on a command line.
//
// `security add-generic-password -w <secret>` exposes the secret to anything
// that can list processes for as long as the command runs. `security -i` reads
// its command from stdin instead, and -X takes the value as hex, which stores
// the same raw bytes -w would (so items written either way read back the same)
// and needs no quoting however the secret is shaped.
//
// A secret too long for one such command is split across several items (see
// keychain_darwin_parts.go).
func (b *securityBackend) set(account, secret string) error {
	line, err := addCommand(b.service, account, secret)
	if err != nil {
		return keyringErr("store secret", b.service, account, "", err)
	}
	before := b.partCount(account)
	if len(line) > maxScriptLine {
		return b.setInParts(account, secret, before)
	}
	if err := b.runAdd(b.service, account, line, secret); err != nil {
		return err
	}
	b.deleteParts(account, 0, before)
	return nil
}

// maxScriptLine is the longest command `security -i` is given. It reads each
// line into a 4096-byte buffer and treats what does not fit as the next
// command: the secret is stored cut short, and the remainder comes back in an
// "unknown command" diagnostic.
const maxScriptLine = 4000

// addCommand is the `security -i` line that stores secret under service and
// account, replacing what is there.
func addCommand(service, account, secret string) (string, error) {
	quotedService, err := quoteSecurityArg(service)
	if err != nil {
		return "", err
	}
	quotedAccount, err := quoteSecurityArg(account)
	if err != nil {
		return "", err
	}
	return "add-generic-password -s " + quotedService + " -a " + quotedAccount +
		" -X " + hex.EncodeToString([]byte(secret)) + " -U\n", nil
}

func (b *securityBackend) runAdd(service, account, line, secret string) error {
	out, err := b.runScript(line)
	if err != nil {
		return keyringErr("store secret", service, account, withoutSecret(out, secret), err)
	}
	return nil
}

// withoutSecret drops a diagnostic that repeats any stretch of the secret as
// it was sent, since the diagnostic is about to be put in an error message.
func withoutSecret(out, secret string) string {
	const stretch = 16
	encoded := hex.EncodeToString([]byte(secret))
	if len(encoded) <= stretch {
		if strings.Contains(out, encoded) {
			return ""
		}
		return out
	}
	for i := 0; i+stretch <= len(encoded); i++ {
		if strings.Contains(out, encoded[i:i+stretch]) {
			return ""
		}
	}
	return out
}

var errUnquotable = errors.New("name contains a line break or control character")

// quoteSecurityArg quotes a service or account name for `security -i`, which
// splits its input on whitespace and honours double quotes with backslash
// escapes. A line break would end the command and start another, so a name
// holding one is refused rather than escaped.
func quoteSecurityArg(arg string) (string, error) {
	for _, r := range arg {
		if r < 0x20 || r == 0x7f {
			return "", errUnquotable
		}
	}
	escaped := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(arg)
	return `"` + escaped + `"`, nil
}

func (b *securityBackend) delete(account string) error {
	parts := b.partCount(account)
	out, err := b.run("delete-generic-password", "-s", b.service, "-a", account)
	if err != nil {
		return keyringErr("delete secret", b.service, account, out, err)
	}
	b.deleteParts(account, 0, parts)
	return nil
}

// deleteAll removes every item under the service, and every part of a split
// secret. The `security` CLI deletes one matching item per call, so this loops
// until none remain (it reports an error once the service is empty, the
// expected terminator).
func (b *securityBackend) deleteAll() error {
	for _, service := range []string{b.service, b.partsService()} {
		for {
			if _, err := b.run("delete-generic-password", "-s", service); err != nil {
				break
			}
		}
	}
	return nil
}

// runSecurity invokes the macOS `security` CLI. It uses CombinedOutput so the
// tool's diagnostic (written to stderr) is captured and can be surfaced in error
// messages instead of being discarded.
func runSecurity(args ...string) (string, error) {
	out, err := exec.Command("security", args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// runSecurityScript runs one `security` command read from stdin, so its
// arguments never appear in the process list. A failing command sets the exit
// status exactly as it does when run directly.
func runSecurityScript(line string) (string, error) {
	cmd := exec.Command("security", "-i")
	cmd.Stdin = strings.NewReader(line)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}
