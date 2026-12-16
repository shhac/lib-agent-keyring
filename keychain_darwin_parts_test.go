//go:build darwin

package keyring

import (
	"errors"
	"strings"
	"testing"
)

func secretOf(size int) string {
	var b strings.Builder
	for i := 0; b.Len() < size; i++ {
		b.WriteString(`{"refresh_token":"ver:1-hint:`)
		b.WriteString(strings.Repeat("é/+=", i%7+1))
		b.WriteString("\"}.")
	}
	return b.String()[:size]
}

func TestSecretsOfEverySizeReadBackWhole(t *testing.T) {
	for _, size := range []int{1, 1900, 2014, 2100, 4096, 9000, 60000} {
		keychain := newMemoryKeychain()
		b := keychain.backend(testService)
		secret := secretOf(size)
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
	if err := keychain.backend(testService).set("acct", "hunter2"); err != nil {
		t.Fatal(err)
	}
	if len(keychain.items) != 1 || keychain.items[itemKey(testService, "acct")] != "hunter2" {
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
	b := keychain.backend(testService)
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
		m, split := parseManifest(keychain.items[itemKey(testService, "acct")])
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
	b := keychain.backend(testService)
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
	b := keychain.backend(testService)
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

// The last secret stored as one item, and the first stored in parts.
func TestTheSplitFallsExactlyWhereOneCommandIsFull(t *testing.T) {
	longest := (maxScriptLine - len(addCommand(testService, "acct", ""))) / 2
	for _, tt := range []struct {
		size  int
		split bool
	}{{longest, false}, {longest + 1, true}} {
		keychain := newMemoryKeychain()
		b := keychain.backend(testService)
		secret := strings.Repeat("s", tt.size)
		if err := b.set("acct", secret); err != nil {
			t.Fatal(err)
		}
		_, split := parseManifest(keychain.items[itemKey(testService, "acct")])
		if got, ok := b.get("acct"); split != tt.split || !ok || got != secret {
			t.Errorf("size %d: split=%v, found=%v, read back %d bytes", tt.size, split, ok, len(got))
		}
	}
}

// Whatever is wrong with the parts, the answer is "not found": never some of
// a secret, and never another one.
func TestDamagedPartsReadAsNotFound(t *testing.T) {
	const partCount = 7
	other := manifest{parts: partCount, checksum: checksum("another secret")}.String()
	tests := []struct {
		name   string
		damage func(items map[string]string, head, parts string)
	}{
		{"a part is missing", func(items map[string]string, _, parts string) { delete(items, itemKey(parts, "acct/1")) }},
		{"a part is not base64", func(items map[string]string, _, parts string) { items[itemKey(parts, "acct/1")] = "!!!" }},
		{"two parts are swapped", func(items map[string]string, _, parts string) {
			first, last := itemKey(parts, "acct/0"), itemKey(parts, "acct/6")
			items[first], items[last] = items[last], items[first]
		}},
		{"the manifest is another secret's", func(items map[string]string, head, _ string) { items[itemKey(head, "acct")] = other }},
		{"the manifest counts one too few", func(items map[string]string, head, _ string) {
			m, _ := parseManifest(items[itemKey(head, "acct")])
			m.parts--
			items[itemKey(head, "acct")] = m.String()
		}},
		{"the manifest counts one too many", func(items map[string]string, head, _ string) {
			m, _ := parseManifest(items[itemKey(head, "acct")])
			m.parts++
			items[itemKey(head, "acct")] = m.String()
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			keychain := newMemoryKeychain()
			b := keychain.backend(testService)
			if err := b.set("acct", secretOf(9000)); err != nil {
				t.Fatal(err)
			}
			if m, _ := parseManifest(keychain.items[itemKey(testService, "acct")]); m.parts != partCount {
				t.Fatalf("the fixture is in %d parts; the cases assume %d", m.parts, partCount)
			}
			tt.damage(keychain.items, testService, b.partsService())
			if got, ok := b.get("acct"); ok {
				t.Errorf("read back %d bytes", len(got))
			}
		})
	}
}

// A secret that would read back as a manifest is refused when it is stored,
// not lost when it is read.
func TestASecretShapedLikeAManifestIsRefused(t *testing.T) {
	keychain := newMemoryKeychain()
	b := keychain.backend(testService)
	lookalike := manifest{parts: 3, checksum: checksum("x")}.String()
	if err := b.set("acct", lookalike); err == nil {
		t.Fatal("stored a secret that get would report as not found")
	}
	if len(keychain.items) != 0 {
		t.Errorf("items = %v", keychain.items)
	}
}

// A manifest is data from the keychain. One that is wrong, or planted, must
// not decide how long a delete runs.
func TestCleanupIsBoundedWhateverTheKeychainHolds(t *testing.T) {
	calls := 0
	b := fakeSecurity(func(args ...string) (string, error) {
		calls++
		if args[0] == "find-generic-password" {
			return manifestPrefix + "999999999:" + checksum("x"), nil
		}
		return "", nil // every delete "succeeds", as if parts never ran out
	})
	if err := b.delete("acct"); err != nil {
		t.Fatal(err)
	}
	if err := b.set("acct", "short"); err != nil {
		t.Fatal(err)
	}
	if calls > 2*maxParts+10 {
		t.Errorf("made %d calls", calls)
	}
}

// Parts written by a write that never reached its manifest have nothing
// pointing at them. The next delete, or the next write, still removes them.
func TestPartsWithNoManifestAreStillCleanedUp(t *testing.T) {
	for _, tt := range []struct {
		name string
		then func(b *securityBackend) error
	}{
		{"by a delete", func(b *securityBackend) error { _ = b.delete("acct"); return nil }},
		{"by a short write", func(b *securityBackend) error { return b.set("acct", "short") }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			keychain := newMemoryKeychain()
			b := keychain.backend(testService)
			keychain.failAfter = 3
			if err := b.set("acct", secretOf(9000)); err == nil {
				t.Fatal("the stopped write reported success")
			}
			keychain.failAfter = 0
			if err := tt.then(b); err != nil {
				t.Fatal(err)
			}
			for key := range keychain.items {
				if strings.HasPrefix(key, b.partsService()+"\x00") {
					t.Fatalf("a part outlived it: %q", key)
				}
			}
		})
	}
}

// The incident this file answers: a failed write of one part repeated the
// tail of what it was sending.
func TestAFailedPartNeverEchoesWhatItCarried(t *testing.T) {
	keychain := newMemoryKeychain()
	b := keychain.backend(testService)
	sent := 0
	var payload string
	b.runScript = func(line string) (string, error) {
		if sent++; sent < 3 {
			return keychain.script(line)
		}
		payload = strings.Fields(line)[6]
		return `security: unknown command "` + payload[len(payload)-200:] + `"`, errBoom
	}
	err := b.set("acct", secretOf(9000))
	if err == nil {
		t.Fatal("expected an error")
	}
	for i := 0; i+16 <= len(payload); i += 16 {
		if strings.Contains(err.Error(), payload[i:i+16]) {
			t.Fatalf("error carries part of the secret: %v", err)
		}
	}
	if !strings.Contains(err.Error(), "acct/2") || !strings.Contains(err.Error(), b.partsService()) {
		t.Errorf("error does not say which item failed: %v", err)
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
		{manifestPrefix + "+3:" + checksum("x"), false},
		{manifestPrefix + "03:" + checksum("x"), false},
		{manifestPrefix + "999999999:" + checksum("x"), false},
		{manifestPrefix + "4097:" + checksum("x"), false},
		{manifestPrefix + "4096:" + checksum("x"), true},
		{manifestPrefix + "3:" + strings.Repeat("z", 64), false},
		{manifestPrefix + "3:" + strings.ToUpper(checksum("x")), false},
	}
	for _, tt := range tests {
		if _, split := parseManifest(tt.value); split != tt.split {
			t.Errorf("parseManifest(%q) split = %v", tt.value, split)
		}
	}
}

func TestWhatCannotBeStoredInPartsIsRefused(t *testing.T) {
	keychain := newMemoryKeychain()
	b := keychain.backend(testService)
	if err := b.set(strings.Repeat("n", 3950), secretOf(5000)); !errors.Is(err, errNameTooLong) {
		t.Errorf("a name with no room left: %v", err)
	}
	if err := b.set("acct", strings.Repeat("s", 8<<20)); !errors.Is(err, errTooLong) {
		t.Errorf("an 8 MB secret: %v", err)
	}
	if len(keychain.items) != 0 {
		t.Errorf("%d items were written anyway", len(keychain.items))
	}
}
