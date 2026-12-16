//go:build darwin

package keyring

import (
	"encoding/hex"
	"errors"
	"strings"
)

var errBoom = errors.New("exit status 1")

// fakeSecurity builds a securityBackend whose `security` calls are intercepted,
// so the arg construction and error wrapping are tested without a real keychain.
func fakeSecurity(run func(args ...string) (string, error)) *securityBackend {
	// Routed through the same fake, as the single argument "-i <line>", so
	// tests that only care that a call happened need no second double.
	return testBackend(testService, run, func(line string) (string, error) { return run("-i", line) })
}

const testService = "app.paulie.test"

func testBackend(service string, run func(args ...string) (string, error), runScript func(string) (string, error)) *securityBackend {
	return &securityBackend{service: service, run: run, runScript: runScript, state: func() Status { return Ready }}
}

// memoryKeychain behaves like `security` against a keychain held in memory,
// including the fault this file exists for: `security -i` reads 4096 bytes of
// a line, runs that, and reports the rest as an unknown command.
type memoryKeychain struct {
	items map[string]string
	// failAfter makes every add past this many fail, for a write that stops
	// part-way. Zero never fails.
	failAfter, adds int
}

func newMemoryKeychain() *memoryKeychain {
	return &memoryKeychain{items: map[string]string{}}
}

func (m *memoryKeychain) backend(service string) *securityBackend {
	return testBackend(service, m.run, m.script)
}

func itemKey(service, account string) string { return service + "\x00" + account }

func (m *memoryKeychain) run(args ...string) (string, error) {
	flag := func(name string) string {
		for i := 1; i+1 < len(args); i++ {
			if args[i] == name {
				return args[i+1]
			}
		}
		return ""
	}
	service, account := flag("-s"), flag("-a")
	switch args[0] {
	case "find-generic-password":
		value, found := m.items[itemKey(service, account)]
		if !found {
			return "security: The specified item could not be found in the keychain.", errBoom
		}
		return securityPrints(value), nil
	case "delete-generic-password":
		for key := range m.items {
			if key == itemKey(service, account) || (account == "" && strings.HasPrefix(key, service+"\x00")) {
				delete(m.items, key)
				return "", nil
			}
		}
		return "security: The specified item could not be found in the keychain.", errBoom
	}
	return "security: unknown command", errBoom
}

const securityLineBuffer = 4096

func (m *memoryKeychain) script(line string) (string, error) {
	m.adds++
	if m.failAfter > 0 && m.adds > m.failAfter {
		return "security: SecKeychainItemCreateFromContent: write permission denied", errBoom
	}
	overflow := ""
	if len(line) > securityLineBuffer-1 {
		line, overflow = line[:securityLineBuffer-1], line[securityLineBuffer-1:]
	}
	fields := strings.Fields(line)
	// add-generic-password -s "svc" -a "acct" -X <hex> -U
	value, err := hex.DecodeString(strings.TrimSuffix(fields[6], "\n"))
	if err != nil {
		value, _ = hex.DecodeString(fields[6][:len(fields[6])-1])
	}
	m.items[itemKey(strings.Trim(fields[2], `"`), strings.Trim(fields[4], `"`))] = string(value)
	if overflow != "" {
		return `security: unknown command "` + strings.TrimSpace(overflow) + `"`, errBoom
	}
	return "", nil
}

// securityPrints is what `find-generic-password -g` prints for an item:
// attributes, then the value quoted when it is plain printable ASCII with no
// quote or backslash, and otherwise as hex followed by an escaped rendering.
func securityPrints(value string) string {
	const attributes = "keychain: \"/Users/x/Library/Keychains/login.keychain-db\"\nclass: \"genp\"\nattributes:\n    \"svce\"<blob>=\"password: not this line\"\n"
	plain := true
	for _, c := range []byte(value) {
		if c < 0x20 || c > 0x7e || c == '"' || c == '\\' {
			plain = false
		}
	}
	if plain {
		return attributes + `password: "` + value + `"`
	}
	return attributes + "password: 0x" + strings.ToUpper(hex.EncodeToString([]byte(value))) + `  "..."`
}
