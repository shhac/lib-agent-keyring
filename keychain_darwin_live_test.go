//go:build darwin

package keyring

import (
	"os"
	"strings"
	"testing"
)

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
	for _, secret := range []string{
		"café", "two\nlines", "tab\there", "日本語", `say "hi" \ there`, " lead and trail ", "c3a9", "0xc3a9",
		strings.Repeat("é", 3000),
	} {
		if err := k.Set("acct", secret); err != nil {
			t.Fatalf("%q: %v", secret, err)
		}
		if got, ok := k.Get("acct"); !ok || got != secret {
			t.Errorf("stored %.20q (%d bytes), read back %.20q (%d bytes)", secret, len(secret), got, len(got))
		}
	}
	if err := k.Set("acct", ""); err != nil {
		t.Fatalf("an empty secret: %v", err)
	}
	if got, ok := k.Get("acct"); ok {
		t.Errorf("found %q after an empty Set", got)
	}
	if err := k.Set("acct", ""); err != nil {
		t.Fatalf("an empty secret with nothing stored: %v", err)
	}
	if err := k.Set("acct", "back again"); err != nil {
		t.Fatal(err)
	}
	if err := k.Delete("acct"); err != nil {
		t.Fatal(err)
	}
	if _, ok := k.Get("acct"); ok {
		t.Error("still readable after delete")
	}
}
