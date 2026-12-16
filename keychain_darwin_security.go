//go:build darwin

package keyring

import (
	"encoding/hex"
	"errors"
	"os/exec"
	"strings"
)

// The `security` CLI, one item at a time. Everything here is about a single
// keychain item; what a secret is made of is the backend's business.

// find reads one item's value exactly as it was stored.
//
// It asks with -g, not -w. Given -w, `security` prints a value that is not
// plain printable ASCII (an accented letter, a tab, a line break) as bare hex,
// which cannot be told from a secret that really is hex. -g says which it is:
//
//	password: "plain text"
//	password: 0x636166C3A9  "caf\303\251"
func (b *securityBackend) find(service, account string) (string, bool) {
	out, err := b.run("find-generic-password", "-s", service, "-a", account, "-g")
	if err != nil {
		return "", false
	}
	return parsePassword(out)
}

// parsePassword takes the value out of what `find-generic-password -g`
// prints: the item's attributes, and one "password:" line.
func parsePassword(out string) (string, bool) {
	for line := range strings.SplitSeq(out, "\n") {
		printed, found := strings.CutPrefix(strings.TrimRight(line, "\r"), "password: ")
		if !found {
			continue
		}
		if encoded, isHex := strings.CutPrefix(printed, "0x"); isHex {
			encoded, _, _ = strings.Cut(encoded, " ")
			value, err := hex.DecodeString(encoded)
			if err != nil || len(value) == 0 {
				return "", false
			}
			return string(value), true
		}
		// The quoted form is used only for values with no quote or backslash
		// in them, so the outermost pair is the whole of it.
		value, quoted := strings.CutPrefix(printed, `"`)
		value, closed := strings.CutSuffix(value, `"`)
		return value, quoted && closed && value != ""
	}
	return "", false
}

// add writes one item without putting its value on a command line.
//
// `security add-generic-password -w <value>` exposes the value to anything
// that can list processes for as long as the command runs. `security -i` reads
// its command from stdin instead, and -X takes the value as hex, which stores
// the same raw bytes -w would (so items written either way read back the same)
// and needs no quoting however the value is shaped.
//
// The caller has checked the command fits (fitsOneCommand): a longer one is
// not refused by `security` but cut.
func (b *securityBackend) add(service, account, value string) error {
	out, err := b.runScript(addCommand(service, account, value))
	if err != nil {
		return keyringErr("store secret", service, account, withoutValue(out, value), err)
	}
	return nil
}

// maxScriptLine is the longest command `security -i` is given. It reads each
// line into a 4096-byte buffer and treats what does not fit as the next
// command: the value is stored cut short, and the remainder comes back in an
// "unknown command" diagnostic.
const maxScriptLine = 4000

func fitsOneCommand(service, account, value string) bool {
	return len(addCommand(service, account, value)) <= maxScriptLine
}

// addCommand is the `security -i` line that stores value under service and
// account, replacing what is there. A name that cannot be quoted has been
// refused already (storable), and comes out here as an empty one.
func addCommand(service, account, value string) string {
	quotedService, _ := quoteSecurityArg(service)
	quotedAccount, _ := quoteSecurityArg(account)
	return "add-generic-password -s " + quotedService + " -a " + quotedAccount +
		" -X " + hex.EncodeToString([]byte(value)) + " -U\n"
}

// withoutValue drops a diagnostic that repeats any stretch of the value as it
// was sent, since the diagnostic is about to be put in an error message.
func withoutValue(out, value string) string {
	encoded := hex.EncodeToString([]byte(value))
	stretch := min(16, len(encoded))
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

// runSecurity invokes the macOS `security` CLI. It uses CombinedOutput so the
// tool's diagnostic (written to stderr) is captured and can be surfaced in error
// messages instead of being discarded; -g prints the password there too.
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
