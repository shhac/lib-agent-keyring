//go:build darwin

package keyring

import (
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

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
	return &securityBackend{service: service, run: m.run, runScript: m.script, state: func() Status { return Ready }}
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
		return value, nil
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

func secretOf(size int) string {
	var b strings.Builder
	for i := 0; b.Len() < size; i++ {
		b.WriteString(`{"refresh_token":"ver:1-hint:`)
		b.WriteString(strings.Repeat("é/+=", i%7+1))
		b.WriteString("\"} \n")
	}
	return b.String()[:size]
}

func TestSecretsOfEverySizeReadBackWhole(t *testing.T) {
	for _, size := range []int{1, 1900, 1960, 1961, 2014, 2100, 4096, 9000, 60000} {
		keychain := newMemoryKeychain()
		b := keychain.backend("app.paulie.test")
		secret := strings.TrimSpace(secretOf(size))
		if err := b.set("acct", secret); err != nil {
			t.Fatalf("size %d: set: %v", size, err)
		}
		if got, ok := b.get("acct"); !ok || got != secret {
			t.Errorf("size %d: read back %d bytes, found=%v", size, len(got), ok)
		}
	}
}

// A short secret is stored as it always was, so older versions and other
// tools still read it.
func TestAShortSecretIsOneRawItem(t *testing.T) {
	keychain := newMemoryKeychain()
	if err := keychain.backend("app.paulie.test").set("acct", "hunter2"); err != nil {
		t.Fatal(err)
	}
	if len(keychain.items) != 1 || keychain.items[itemKey("app.paulie.test", "acct")] != "hunter2" {
		t.Errorf("items = %v", keychain.items)
	}
}

func TestNoCommandOutgrowsTheLineBuffer(t *testing.T) {
	keychain := newMemoryKeychain()
	b := keychain.backend("app.paulie.agent-sql.session")
	longest := 0
	send := b.runScript
	b.runScript = func(line string) (string, error) {
		longest = max(longest, len(line))
		return send(line)
	}
	if err := b.set("a-credential-with-a-long-name", secretOf(50000)); err != nil {
		t.Fatal(err)
	}
	if longest > maxScriptLine || longest < maxScriptLine-8 {
		t.Errorf("longest command was %d bytes, want just under %d", longest, maxScriptLine)
	}
}

func TestReplacingASecretLeavesNoPartsBehind(t *testing.T) {
	keychain := newMemoryKeychain()
	b := keychain.backend("app.paulie.test")
	steps := []struct {
		secret    string
		wantItems int
	}{
		{secretOf(9000), 0},
		{secretOf(3000), 0},
		{"short", 1},
		{secretOf(9000), 0},
	}
	for i, step := range steps {
		if err := b.set("acct", step.secret); err != nil {
			t.Fatal(err)
		}
		if got, ok := b.get("acct"); !ok || got != step.secret {
			t.Fatalf("step %d: read back %d bytes, found=%v", i, len(got), ok)
		}
		m, split := parseManifest(keychain.items[itemKey("app.paulie.test", "acct")])
		want := step.wantItems
		if split {
			want = m.parts + 1
		}
		if len(keychain.items) != want {
			t.Errorf("step %d: %d items in the keychain, want %d", i, len(keychain.items), want)
		}
	}

	if err := b.delete("acct"); err != nil {
		t.Fatal(err)
	}
	if len(keychain.items) != 0 {
		t.Errorf("delete left %d items", len(keychain.items))
	}
}

func TestDeleteAllRemovesPartsAndLeavesOtherServicesAlone(t *testing.T) {
	keychain := newMemoryKeychain()
	b := keychain.backend("app.paulie.test")
	other := keychain.backend("app.paulie.test.session")
	for _, err := range []error{b.set("one", secretOf(5000)), b.set("two", "short"), other.set("kept", "theirs")} {
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := b.deleteAll(); err != nil {
		t.Fatal(err)
	}
	if got, ok := other.get("kept"); len(keychain.items) != 1 || !ok || got != "theirs" {
		t.Errorf("items after deleteAll = %d, other service readable = %v", len(keychain.items), ok)
	}
}

// A write that stops part-way must not read back as a secret: not the new
// one cut short, and not the old one with new parts spliced in.
func TestATornWriteReadsAsNotFound(t *testing.T) {
	keychain := newMemoryKeychain()
	b := keychain.backend("app.paulie.test")
	if err := b.set("acct", secretOf(9000)); err != nil {
		t.Fatal(err)
	}
	keychain.adds, keychain.failAfter = 0, 2
	if err := b.set("acct", strings.ToUpper(secretOf(9000))); err == nil {
		t.Fatal("the failed write reported success")
	}
	if got, ok := b.get("acct"); ok {
		t.Errorf("read back %d bytes from a torn write", len(got))
	}
}

func TestParseManifest(t *testing.T) {
	valid := manifest{parts: 3, checksum: checksum("x")}.String()
	tests := []struct {
		value string
		split bool
	}{
		{valid, true},
		{"hunter2", false},
		{manifestPrefix, false},
		{manifestPrefix + "3:" + "abc", false},
		{manifestPrefix + "0:" + checksum("x"), false},
		{manifestPrefix + "x:" + checksum("x"), false},
		{" " + valid, false},
	}
	for _, tt := range tests {
		if _, split := parseManifest(tt.value); split != tt.split {
			t.Errorf("parseManifest(%q) split = %v", tt.value, split)
		}
	}
}

// The fault as it happened: the diagnostic held the tail of the secret, not
// all of it, so a check for the whole secret let it through.
func TestSetErrorNeverEchoesAnyStretchOfTheSecret(t *testing.T) {
	secret := secretOf(300)
	encoded := hex.EncodeToString([]byte(secret))
	b := fakeSecurity(func(...string) (string, error) {
		return `security: unknown command "` + encoded[200:] + `"`, errBoom
	})
	err := b.set("acct", secret)
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), encoded[200:260]) {
		t.Errorf("error carries part of the secret: %v", err)
	}
}

func TestANameThatLeavesNoRoomIsRefused(t *testing.T) {
	b := newMemoryKeychain().backend("app.paulie.test")
	if err := b.set(strings.Repeat("n", 3950), secretOf(5000)); err == nil {
		t.Fatal("expected an error")
	}
}

// Against the real login keychain, which is where the line limit lives. Run
// with KEYRING_LIVE=1; it creates and removes items under a service of its own.
func TestLiveKeychainRoundTrip(t *testing.T) {
	if os.Getenv("KEYRING_LIVE") == "" {
		t.Skip("set KEYRING_LIVE=1 to write to the real login keychain")
	}
	k := New("app.paulie.lib-agent-keyring.live-test")
	if k.Status() != Ready {
		t.Skipf("keychain is %v", k.Status())
	}
	t.Cleanup(func() { _ = k.DeleteAll() })
	for _, size := range []int{10, 1950, 1961, 2014, 2500, 9000} {
		// Printable ASCII, as a token or a JSON session is: `security` prints
		// any other value back as hex, split or not.
		secret := strings.Repeat(`{"access_token":"ver:1-hint+/=="} `, size/34+1)[:size-1] + "}"
		if err := k.Set("acct", secret); err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		if got, ok := k.Get("acct"); !ok || got != secret {
			t.Errorf("size %d: read back %d bytes, found=%v", size, len(got), ok)
		}
	}
	if err := k.Delete("acct"); err != nil {
		t.Fatal(err)
	}
	if _, ok := k.Get("acct"); ok {
		t.Error("still readable after delete")
	}
}
