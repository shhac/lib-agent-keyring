//go:build darwin

package keyring

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

var errBoom = errors.New("exit status 1")

// fakeSecurity builds a securityBackend whose `security` calls are intercepted,
// so the arg construction and error wrapping are tested without a real keychain.
func fakeSecurity(run func(args ...string) (string, error)) *securityBackend {
	return &securityBackend{
		service: "app.paulie.test",
		run:     run,
		// Routed through the same fake, as the single argument "-i <line>", so
		// tests that only care that a call happened need no second double.
		runScript: func(line string) (string, error) { return run("-i", line) },
		state:     func() Status { return Ready },
	}
}

func TestSecurityBackend_GetSetArgs(t *testing.T) {
	var lastArgs []string
	b := fakeSecurity(func(args ...string) (string, error) {
		lastArgs = args
		if args[0] == "find-generic-password" {
			return "the-secret", nil
		}
		return "", nil
	})

	if v, ok := b.get("acct"); !ok || v != "the-secret" {
		t.Errorf("get = %q, %v", v, ok)
	}
	if lastArgs[0] != "find-generic-password" || lastArgs[2] != "app.paulie.test" || lastArgs[4] != "acct" {
		t.Errorf("get args = %v", lastArgs)
	}
	if err := b.set("acct", "s"); err != nil {
		t.Fatal(err)
	}
	if lastArgs[0] != "-i" || !strings.HasPrefix(lastArgs[1], "add-generic-password ") {
		t.Errorf("set args = %v", lastArgs)
	}
}

// The secret must reach `security` on stdin, hex-encoded, and never as an
// argument: arguments are visible to anything that can list processes.
func TestSecurityBackend_SetKeepsTheSecretOffTheCommandLine(t *testing.T) {
	const secret = `{"secret_access_key":"abc/def+ghi==","note":"two words"}`
	var argCalls [][]string
	var script string
	b := &securityBackend{
		service:   "app.paulie.test",
		run:       func(args ...string) (string, error) { argCalls = append(argCalls, args); return "", nil },
		runScript: func(line string) (string, error) { script = line; return "", nil },
		state:     func() Status { return Ready },
	}
	if err := b.set(`session:my "alias"`, secret); err != nil {
		t.Fatal(err)
	}
	for _, call := range argCalls {
		joined := strings.Join(call, " ")
		if strings.Contains(joined, "abc/def") || strings.Contains(joined, hex.EncodeToString([]byte(secret))) {
			t.Errorf("the secret was passed as an argument: %v", call)
		}
	}
	want := `add-generic-password -s "app.paulie.test" -a "session:my \"alias\"" -X ` +
		hex.EncodeToString([]byte(secret)) + " -U\n"
	if script != want {
		t.Errorf("script = %q\nwant     %q", script, want)
	}
	if strings.Contains(script, "abc/def") {
		t.Error("the secret appears unencoded in the script")
	}
}

// A line break in a name would end the command and begin another.
func TestSecurityBackend_SetRefusesANameThatCouldInjectACommand(t *testing.T) {
	ran := false
	b := fakeSecurity(func(...string) (string, error) { ran = true; return "", nil })
	err := b.set("acct\ndelete-generic-password -s app.paulie.test", "s")
	if err == nil {
		t.Fatal("a name with a line break was accepted")
	}
	if ran {
		t.Error("security was run anyway")
	}
}

func TestSecurityBackend_SetErrorNeverEchoesTheSecret(t *testing.T) {
	encoded := hex.EncodeToString([]byte("hunter2"))
	b := fakeSecurity(func(...string) (string, error) {
		return "security: bad command: add-generic-password -X " + encoded, errBoom
	})
	err := b.set("acct", "hunter2")
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), encoded) || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("error carries the secret: %v", err)
	}
}

func TestSecurityBackend_DeleteArgs(t *testing.T) {
	var firstArgs []string
	b := fakeSecurity(func(args ...string) (string, error) {
		if args[0] == "delete-generic-password" && firstArgs == nil {
			firstArgs = args
		}
		return "", nil
	})
	if err := b.delete("acct"); err != nil {
		t.Fatal(err)
	}
	if firstArgs[0] != "delete-generic-password" || firstArgs[2] != "app.paulie.test" || firstArgs[4] != "acct" {
		t.Errorf("delete args = %v", firstArgs)
	}
}

func TestSecurityBackend_SetErrorIncludesDiagnostic(t *testing.T) {
	b := fakeSecurity(func(...string) (string, error) {
		return "security: SecKeychainItemCreateFromContent: write permission denied", errBoom
	})
	err := b.set("acct", "s")
	if err == nil {
		t.Fatal("expected error")
	}
	for _, want := range []string{"write permission denied", "acct", "app.paulie.test"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q missing %q", err.Error(), want)
		}
	}
	if !errors.Is(err, errBoom) {
		t.Error("wrapped error should preserve the underlying cause")
	}
}

func TestSecurityBackend_DeleteAllLoopsUntilEmpty(t *testing.T) {
	calls := 0
	b := fakeSecurity(func(args ...string) (string, error) {
		if args[0] != "delete-generic-password" {
			t.Fatalf("unexpected call %v", args)
		}
		calls++
		if calls <= 3 { // 3 items, then security reports empty
			return "", nil
		}
		return "security: could not be found", errBoom
	})
	if err := b.deleteAll(); err != nil {
		t.Fatalf("deleteAll = %v", err)
	}
	if calls != 5 {
		t.Errorf("deleteAll made %d calls, want 5 (3 deletes + terminating miss, then a miss for the parts service)", calls)
	}
}
