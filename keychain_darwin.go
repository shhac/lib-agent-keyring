//go:build darwin

package keyring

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
	value, ok := b.find(b.service, account)
	if !ok {
		return "", false
	}
	if m, split := parseManifest(value); split {
		return b.joinParts(account, m)
	}
	return value, true
}

// set stores a secret that fits one `security -i` command as one raw item,
// which is what every version of this library reads, and a longer one in
// parts (keychain_darwin_parts.go).
func (b *securityBackend) set(account, secret string) error {
	if err := b.storable(account, secret); err != nil {
		return keyringErr("store secret", b.service, account, "", err)
	}
	if !fitsOneCommand(b.service, account, secret) {
		return b.setInParts(account, secret)
	}
	if err := b.add(b.service, account, secret); err != nil {
		return err
	}
	b.deleteParts(account, 0)
	return nil
}

// storable refuses, before `security` is run at all, what could not be stored
// faithfully: a name that would break out of its command, and a secret that
// would read back as a manifest of parts.
func (b *securityBackend) storable(account, secret string) error {
	for _, name := range []string{b.service, account} {
		if _, err := quoteSecurityArg(name); err != nil {
			return err
		}
	}
	if _, reserved := parseManifest(secret); reserved {
		return errReservedValue
	}
	return nil
}

// delete removes the item and whatever parts go with it. The parts go even
// when there is no item: a write that stopped before its manifest leaves parts
// and nothing pointing at them.
func (b *securityBackend) delete(account string) error {
	out, err := b.run("delete-generic-password", "-s", b.service, "-a", account)
	b.deleteParts(account, 0)
	if err != nil {
		return keyringErr("delete secret", b.service, account, out, err)
	}
	return nil
}

// deleteAll removes every item under the service, and every part of a split
// secret.
func (b *securityBackend) deleteAll() error {
	b.drain(b.service)
	b.drain(b.partsService())
	return nil
}

// drain deletes a service's items one at a time, which is all `security` does
// per call, until it reports there are none left.
func (b *securityBackend) drain(service string) {
	for {
		if _, err := b.run("delete-generic-password", "-s", service); err != nil {
			return
		}
	}
}
