package keyring

import (
	"errors"
	"fmt"
)

// NoKeychainKey is the env-namespace key that opts out of the OS keychain.
// Setting the resolved variable to a truthy value makes Keyring.Available()
// report false, so callers fall back to the 0600 file store and the OS secret
// store (and any GUI prompt) is never reached — which is what makes the
// credential-write path testable in CI and other non-interactive contexts.
//
// It resolves through the env namespace, so for a service
// "app.paulie.agent-slack" the opt-out var is AGENT_SLACK_NO_KEYCHAIN, with
// LIB_AGENT_NO_KEYCHAIN as the family-wide fallback (set it once to flip every
// agent-* CLI headless).
const NoKeychainKey = "NO_KEYCHAIN"

// NoKeychainEnv is the family-wide opt-out variable: the fallback consulted when
// no per-CLI AGENT_<NAME>_NO_KEYCHAIN is set. Retained for reference and tests.
const NoKeychainEnv = familyPrefix + "_" + NoKeychainKey

// ErrUnavailable is returned by keychain mutations when no OS secret
// store is available (an unsupported platform, or a host with no usable backend).
var ErrUnavailable = errors.New("keyring unavailable on this platform")

// ErrLocked is returned by keychain mutations when the store exists but is
// locked: using it would ask the user to unlock it, so it is not used.
var ErrLocked = errors.New("keyring locked: using it would ask the user to unlock it")

// Status is whether a secret store can answer without asking anyone.
type Status int

const (
	// Ready: the store answers silently.
	Ready Status = iota
	// Locked: the store exists but is locked. Reading or writing it would put
	// an unlock prompt in front of the user, which a headless caller must not
	// do: several at once have wedged macOS's SecurityAgent.
	Locked
	// Unavailable: there is no store, the opt-out is set, or its state could
	// not be read.
	Unavailable
)

func (s Status) String() string {
	switch s {
	case Ready:
		return "ready"
	case Locked:
		return "locked"
	default:
		return "unavailable"
	}
}

// HostStatus reports whether the host's default secret store can answer
// silently, for any service. It never prompts and is cheap enough to ask
// before every use. Only macOS detects a locked store, from the login
// keychain's own status; elsewhere a reachable store reports Ready.
func HostStatus() Status { return hostStatus() }

// backend is the OS-specific secret store behind Keyring. It is selected per-OS
// by newBackend, which is defined once per platform in a build-tagged file
// (keychain_darwin.go uses the macOS `security` CLI; keychain_linux.go and
// keychain_windows.go use the system keyring; keychain_other.go is a no-op). So
// supporting a new OS is a new file, not a conditional sprinkled through methods.
// Methods take the account; the backend closes over the service at construction.
type backend interface {
	// available reports whether this OS backend can be used right now (the store
	// exists and is reachable — e.g. a D-Bus session on Linux). The env opt-out is
	// applied separately, by the Keyring wrapper.
	available() bool
	// status reports, without any interaction, whether the store can answer
	// silently. It is asked only when available is true.
	status() Status
	get(account string) (string, bool)
	set(account, secret string) error
	delete(account string) error
	deleteAll() error
}

// Keyring stores secrets in the host's secret store — the macOS login keychain,
// the Linux Secret Service, or the Windows Credential Manager — keyed by Service
// (e.g. "app.paulie.agent-foo") and an account name. Where no store is available
// it reports Available() == false and mutations return ErrUnavailable, so
// callers fall back to file storage.
type Keyring struct {
	Service string
	env     envNamespace // resolves the NO_KEYCHAIN opt-out
	backend backend      // OS-specific store, selected by newBackend
}

// New returns a Keyring for the given service, deriving the env
// namespace from the service's last dotted segment — so "app.paulie.agent-slack"
// opts out via AGENT_SLACK_NO_KEYCHAIN (or the family-wide LIB_AGENT_NO_KEYCHAIN).
func New(service string) *Keyring {
	return NewWithEnvPrefix(service, prefixFromName(lastSegment(service)))
}

// NewWithEnvPrefix is New with an explicit env prefix (e.g.
// "AGENT_SLACK") instead of one derived from the service. Use it when the
// service id and the desired env namespace don't line up.
func NewWithEnvPrefix(service, prefix string) *Keyring {
	return &Keyring{Service: service, env: envNamespace{Prefix: prefix}, backend: newBackend(service)}
}

// Available reports whether the keychain can be used: the OS backend is reachable
// and the NO_KEYCHAIN opt-out (per-CLI AGENT_<NAME>_NO_KEYCHAIN, or the
// family-wide LIB_AGENT_NO_KEYCHAIN) is not set. When unavailable, callers fall
// back to the file store — which is what makes the credential-write path testable
// headlessly and keeps non-interactive hosts from blocking on a GUI prompt.
func (k *Keyring) Available() bool {
	return k.backend.available() && !k.env.flag(NoKeychainKey)
}

// Status reports whether this keyring can be used without asking anyone: the
// opt-out and the backend's availability first, then the store's own state.
func (k *Keyring) Status() Status {
	if !k.Available() {
		return Unavailable
	}
	return k.backend.status()
}

// ready is the error a call must return instead of touching the store, or nil.
func (k *Keyring) ready() error {
	switch k.Status() {
	case Ready:
		return nil
	case Locked:
		return ErrLocked
	default:
		return ErrUnavailable
	}
}

// Get returns the secret for account and whether it was found. A locked
// store reports not found rather than prompting; ask Status to tell the two
// apart. A secret is never empty: see Set.
func (k *Keyring) Get(account string) (string, bool) {
	if k.ready() != nil {
		return "", false
	}
	return k.backend.get(account)
}

// Set stores secret for account, replacing any existing entry.
//
// An empty secret is the absence of one, on every platform: setting it
// removes whatever was stored, and Get then reports not found. Get has always
// read an empty value that way; storing one anyway left an item that could
// be written and deleted but never read, and macOS could not store it at all.
func (k *Keyring) Set(account, secret string) error {
	if err := k.ready(); err != nil {
		return err
	}
	if secret == "" {
		return k.clear(account)
	}
	return k.backend.set(account, secret)
}

// clear removes what is stored for account, if anything is. It looks first
// because the stores disagree on whether deleting nothing is an error.
func (k *Keyring) clear(account string) error {
	if _, stored := k.backend.get(account); !stored {
		return nil
	}
	return k.backend.delete(account)
}

// Delete removes the secret for account.
func (k *Keyring) Delete(account string) error {
	if err := k.ready(); err != nil {
		return err
	}
	return k.backend.delete(account)
}

// DeleteAll removes every secret stored under the service, including accounts the
// caller doesn't track (orphans).
func (k *Keyring) DeleteAll() error {
	if err := k.ready(); err != nil {
		return err
	}
	return k.backend.deleteAll()
}

// keyringErr builds a descriptive error from a failed backend call, folding in
// the store's own diagnostic when it printed one.
func keyringErr(op, service, account, out string, err error) error {
	if out != "" {
		return fmt.Errorf("keyring: %s for %q (service %q): %w: %s", op, account, service, err, out)
	}
	return fmt.Errorf("keyring: %s for %q (service %q): %w", op, account, service, err)
}
