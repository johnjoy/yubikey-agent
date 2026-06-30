# Using imported / non-attestable PIV keys (local patch)

> **This is a local downstream patch, not an upstream feature.** It loosens one
> of yubikey-agent's security guarantees on purpose. Read the trade-off below
> before enabling it.

## Background

yubikey-agent normally relies on the YubiKey having been provisioned by
`yubikey-agent -setup`, which **generates** the SSH key *on the token*. A key
generated on-token can produce a PIV **attestation** statement: a certificate,
signed by the YubiKey's factory attestation key (slot `f9`), that proves the
private key was created on that specific YubiKey and never left it.

A key that was **imported** into a PIV slot (e.g. an existing RSA key loaded into
slot `9a`) cannot be attested — there is no proof it was generated on-token,
because it wasn't. This is a property of the hardware and **cannot be fixed**
without regenerating the key on the token.

## The problem this patch solves

`piv-go` (the library yubikey-agent uses) reads the slot's attestation
certificate for a single, narrow purpose: to **infer the slot's PIN policy** so
it knows when to prompt for the PIN. It does this inside `PrivateKey()` →
`pinPolicy()` → `Attest(slot)`.

For an imported key, `Attest(9a)` fails. The card returns the APDU status
`0x6a80`, which `piv-go` surfaces as `ErrNotFound` ("data object or application
not found"). yubikey-agent then reports:

```
failed to prepare private key: get attestation cert: data object or application not found
```

…and signing is impossible, even though the private key itself is perfectly
usable on the card.

Matching symptom from `ykman`:

```
$ ykman piv keys attest 9a /tmp/yk9a-attest.pem
ERROR: Attestation failed.
```

## What the patch does

When — and only when — the operator has explicitly opted in, and the error is
**specifically** the "missing attestation" failure, the agent retries
`PrivateKey()` with an **explicit PIN policy**. Supplying an explicit policy
makes `piv-go` skip the attestation lookup entirely, so the key becomes usable.

* The private key **never leaves the YubiKey**. All signing still happens
  on-card. The patch does not export, copy, or handle key material.
* The PIN policy used is **`PINPolicyOnce`** — the PIN is cached for the session,
  matching what `yubikey-agent -setup` configures for generated keys.
* The **touch policy is enforced by the YubiKey hardware** according to how the
  key was imported. The agent cannot set or change it. If you want
  touch-on-every-signature, the key must have been imported with
  `TouchPolicy=ALWAYS`; the agent will then prompt for touch as usual.
* A warning is logged every time the compatibility path is taken:

  ```
  WARNING: missing PIV attestation accepted; key may be imported and is not proven to be generated on-token
  ```

### Scope / safety

The compatibility path triggers **only** for the exact missing-attestation
signature (the `get attestation cert` wrapper combined with the card's
"object not found" status). All other failures continue to propagate unchanged:

* wrong PIN / PIN blocked,
* PC/SC or card-connection failures,
* certificate parsing errors,
* genuine attestation transport failures,
* a missing certificate (empty/wrong slot),
* actual signing errors.

Default behavior is **unchanged** when the opt-in is off: the original error is
returned exactly as before. See `isMissingAttestationError` and the `signers()`
retry in [`main.go`](main.go), and the unit tests in
[`main_test.go`](main_test.go).

## How to enable it

Either is sufficient; the environment variable is the supported way to enable it
from a background service.

* Environment variable (any of `1`, `true`, `yes`, `on`):

  ```
  export YUBIKEY_AGENT_ALLOW_MISSING_ATTESTATION=1
  ```

* CLI flag:

  ```
  yubikey-agent -allow-missing-attestation -l /path/to/agent.sock
  ```

## Homebrew (local tap)

This patch is packaged as a **separate** local formula,
`yubikey-agent-imported`, so it does not collide with or overwrite the upstream
`yubikey-agent` formula. The Homebrew service sets
`YUBIKEY_AGENT_ALLOW_MISSING_ATTESTATION=1` automatically and listens on
`#{var}/run/yubikey-agent.sock`.

```sh
# Install from the local checkout:
brew install --build-from-source local/yubikey-agent-imported/yubikey-agent-imported
brew services start local/yubikey-agent-imported/yubikey-agent-imported

export SSH_AUTH_SOCK=/opt/homebrew/var/run/yubikey-agent.sock   # add to your shell profile

# After editing the Go source, repackage + reinstall:
TAP="$(brew --repository)/Library/Taps/local/homebrew-yubikey-agent-imported"
sh "$TAP/repackage.sh"
brew reinstall --build-from-source local/yubikey-agent-imported/yubikey-agent-imported
brew services restart local/yubikey-agent-imported/yubikey-agent-imported

# Roll back to upstream:
brew services stop local/yubikey-agent-imported/yubikey-agent-imported
brew uninstall yubikey-agent-imported
brew install yubikey-agent && brew services start yubikey-agent
```

## When you should NOT use this

If your key was generated on-token (the normal `yubikey-agent -setup` flow), you
do not need this and should not enable it — attestation is a feature, and
silently bypassing it removes the proof that your key is hardware-bound. Use this
only for keys you knowingly imported and accept cannot be attested.
