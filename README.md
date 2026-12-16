# lib-agent-keyring

The agent-* family's shared **OS secret store**: store and read small secrets in
the macOS login Keychain, the Linux Secret Service, or the Windows Credential
Manager, keyed by a service id and account — with a clean "unavailable" signal so
callers can fall back to file storage on hosts without a usable store.

It exists so the OS-specific backend lives in **one** place. `lib-agent-cli`
(API credentials) and `lib-agent-mcp` (the local-OAuth signing key + pairing
code) both depend on it; neither re-implements keychain access, and the module
stays free of family dependencies (only `go-keyring`).

## Usage

```go
import "github.com/shhac/lib-agent-keyring"

kr := keyring.New("app.example.agent-foo") // reverse-DNS service id
if kr.Available() {
    _ = kr.Set("token", secret)   // store
    v, ok := kr.Get("token")      // read
    _ = kr.Delete("token")        // remove
}
```

- **`New(service)`** derives the opt-out env namespace from the service's last
  dotted segment (`app.paulie.agent-slack` → `AGENT_SLACK`). **`NewWithEnvPrefix`**
  sets it explicitly.
- **`Available()`** is false when no OS store is reachable, or when the opt-out
  env var is set — `AGENT_FOO_NO_KEYCHAIN` (per-CLI) or `LIB_AGENT_NO_KEYCHAIN`
  (family-wide). When false, mutations return `ErrUnavailable` so the caller can
  use a file store. This is what keeps credential writes testable in CI and stops
  non-interactive hosts from blocking on a GUI prompt.
- **`Status()`** says whether the store can answer without asking anyone:
  `Ready`, `Locked` or `Unavailable`. A locked store is never touched: `Get`
  reports not found and mutations return `ErrLocked`, rather than putting an
  unlock prompt in front of the user. Several such prompts at once have wedged
  macOS's SecurityAgent. **`HostStatus()`** asks the same of the host's default
  store without a service, for callers that launch other tools which read it
  (such as a CLI that keeps its login in the keychain).

On macOS the status is the default keychain's own, from `SecKeychainGetStatus`,
called through [purego](https://github.com/ebitengine/purego) so the package
stays CGO-free. It reads state and never prompts, and takes about a
millisecond. The test proves it on a throwaway keychain, never the user's.
Elsewhere a reachable store reports `Ready`: the Linux Secret Service's lock
state cannot be read without asking it for something.

## Backends

| OS | Backend |
|---|---|
| macOS | the `security` CLI (raw values, so existing items stay readable) |
| Linux | Secret Service (libsecret) over D-Bus, via `go-keyring` |
| Windows | Credential Manager, via `go-keyring` |
| other | no-op: `Available()` is false → file fallback |

On macOS a secret reaches `security` on stdin, never as an argument. One such
command holds about 2 KB, so a longer secret (an OAuth session with a refresh
token, say) is stored in parts: items under `<service>.parts`, accounts
`<account>/0`, `<account>/1`, …, with a manifest under the real service and
account that names their number and the secret's SHA-256. The manifest is
written last; a write that stops part-way reads back as not found. `Get`,
`Delete` and `DeleteAll` handle both shapes, and a short secret is still one
raw item. A value is read back byte for byte, whatever it holds: accented
letters, tabs, line breaks, surrounding spaces.

An empty secret is the absence of one, on every platform: `Set(account, "")`
removes what was stored and `Get` then reports not found.

Adding an OS is a new build-tagged file, not a conditional sprinkled through the
methods.

## Develop

```sh
go test ./... -count=1
go vet ./...
golangci-lint run ./...
```

## License

PolyForm Perimeter 1.0.0 — see [LICENSE](LICENSE).
