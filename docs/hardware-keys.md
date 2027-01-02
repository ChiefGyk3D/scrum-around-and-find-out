# Choosing hardware keys for SAFO approvals

> [!WARNING]
> **Software or token-only approval removes the out-of-band human presence check.**
> If an agent runs as your OS user and can write the approval token or use
> the same software credential, it can supply its own approval. A terminal
> prompt or typed confirmation alone cannot tell you and the agent apart.
> Use a hardware key and the root-owned key policy floor for gated dispatches.

Start with **at least two independent FIDO2 devices**. Carry one for daily
use and store the spare separately. More enrolled backups are always
recommended. Two credentials on one device leave you locked out if you
lose that device.

SAFO uses standard OpenSSH FIDO2 security keys. You do not need a YubiKey.
If you already have a pair of compatible keys, start with those.

## Check compatibility before buying

Look for support for all three features on the exact device and firmware
you plan to use.

- **Ed25519-SK.** Guided enrollment uses OpenSSH
  `ssh-keygen -t ed25519-sk -O verify-required`. The resulting public key
  starts with `sk-ssh-ed25519@openssh.com`. Check for EdDSA support in the
  FIDO2 application. A FIDO2 label alone does not guarantee this algorithm.
- **User presence (UP).** The key requires a deliberate physical action,
  such as a touch or button press, and reports presence in the signature.
- **User verification (UV).** The key verifies the user, typically with a
  FIDO2 PIN. The `verify-required` option requests this check. A physical
  touch alone establishes presence without identifying who touched the key.

The computer also needs OpenSSH with security key support and permission
to access the device. Check the [platform notes](key-approval.md#supported-platforms)
before committing to a pair of keys.

Some verifiers also accept existing P-256 security keys
(`sk-ecdsa-sha2-nistp256@openssh.com`). Legacy model approvals follow the
enrolled PIN policy. Lease grants require **both UP and UV** even with
an older key. A successful legacy signature alone does not establish that
the key can grant a lease or pass guided enrollment.

## Choose a daily key and a backup

### Commercial keys

The [YubiKey 5 Series](https://www.yubico.com/products/yubikey-5-overview/)
is a good daily choice. Yubico lists IP68 water and dust protection,
crush resistance, no batteries and no moving parts. Those features matter
for a key that spends every day in a pocket or bag. Ed25519-SK requires
[YubiKey firmware 5.2.3 or newer](https://developers.yubico.com/SSH/Securing_SSH_with_FIDO2.html).
Check the firmware version and connector before buying, especially if
you're considering a used key.

Other compatible FIDO2 keys work through the same OpenSSH interface.
YubiKey Manager (`ykman`) is optional. The enrollment wizard can use it to
suggest a label. You can enter your own label for any device.

### A lower-cost spare with a Raspberry Pi Pico 2

If you can't justify two commercial keys yet, we recommend a **Raspberry Pi
Pico 2 (RP2350)** running [pico-fido](https://github.com/polhenarejos/pico-fido)
as a spare. Build pico-fido with **`-DENABLE_EDDSA=1`** for
Ed25519-SK support. Confirm the build targets your board.

**We do not recommend the Pico 2 as a daily driver.** The development board
is much less robust and durable than a YubiKey. Keep it protected in a
separate location and test it periodically.

pico-fido is an independent, third-party open source firmware project.
You take responsibility for the firmware you install and the physical
security of the board. Before trusting it with approvals, do the following.

1. Inspect the source, dependencies and build instructions for the exact
   revision you intend to use. Verify the firmware build and its origin
   before flashing it.
2. Check how that build handles physical presence. Require a real button
   press for each signature. Reject a build that automatically confirms
   presence or allows unattended approval.
3. Configure a FIDO2 PIN. Test both the press and PIN checks in isolation
   before enrolling the board in a trusted roster.
4. Repeat the checks after firmware changes. Keep another working key
   available through the entire update.

An OpenSSH signature can report UP and UV only as reliably as the firmware
implements them. SAFO does not attest to a board's firmware or establish
that it protects key material as well as a commercial device.

## Enroll and test each device

Before you enroll a test key, follow steps 1 and 2 of
[Rehearsal without the live roster](key-approval-recovery.md#rehearsal-without-the-live-roster)
to prepare a disposable environment. A separate OS account on the same
system still shares SAFO's fixed trust paths under `/etc/safo`. Keep the
live roster out of the container. Both the recovery and lease rehearsals
include revocation, so use dedicated test keys.

Run the following steps inside that environment with your test keys.
Use a trusted terminal and a private `~/.ssh` directory. Keep PINs out of
commands, agent prompts, issue descriptions and logs.

1. Run `safo approve keys setup`. Press Enter for two keys. Connect only the
   requested device at each step and give each its own label, such as
   `daily` and `spare`. Review the proposed changes before confirming them.
2. Run `safo approve keys list` and check both entries. Keep each device's
   OpenSSH handle and adjacent public key available for recovery. A copy
   of a handle still requires the original device.
3. Run `safo approve setup` to select key approval for gated model dispatches.
   Run `safo approve doctor` to check the roster, local handles and policy.
   Doctor cannot tell you which device is plugged in.
4. Test each device alone, including the spare. Start a harmless model
   approval challenge and cancel the PIN request. On a fresh attempt,
   withhold the touch until the prompt expires.
   Neither attempt should produce an approval. Then confirm that the correct
   PIN and a deliberate physical action succeed. Stop if an unattended
   attempt succeeds.
5. If you plan to grant leases, provision an isolated test broker as well.
   Follow the [physical key rehearsal](key-approval-ux.md#physical-key-rehearsal)
   with your test keys in place of the example devices.
   Confirm that canceling the touch leaves no grant.

When you're ready to enroll your daily key and spare, repeat steps 1
through 4 on the intended system. Keep revocation drills in the disposable
environment.

For details, see [broker enrollment](approval-broker.md#enroll-hardware-keys)
and [guided model approval setup](key-approval.md#guided-setup).

### Protect the approval method

Selecting key mode in a user-writable configuration leaves a same-user
process able to change that setting. Once you've tested the spare, review
the policy transaction with `safo approve policy --floor key --print-script`.
The owner can apply the root-owned floor with `safo approve policy --floor key`.
The readiness signature proves the key works without creating an approval.

Check the effective method with `safo approve method` and verify the policy
with `safo approve doctor`. The floor prevents user configuration from
downgrading gated dispatches to token approval. Protect administrator
access as well. Roster changes rely on sudo, and an active sudo session
or passwordless sudo can expose that authority to a same-user process.

## Know what each touch authorizes

- **One gated model dispatch.** Check the model, issue and brief against
  the original request. Before approving, match the challenge digest
  prefix in the terminal to the one in the session's denial message.
  Refuse an unexpected touch prompt or a digest mismatch.
- **One lease grant.** Check every issue, scope, time limit, call count
  and spending cap. Every scope applies to every listed issue. The broker
  can debit multiple matching calls without another touch, even after
  you unplug the key. Other processes running as the caller can use that
  lease. Keep limits narrow and revoke unused leases.
- **Legacy token approval.** This path has no physical presence check.
  A typed token cannot authorize a lease or satisfy key mode.

The [approval broker](approval-broker.md#task-leases) must be available to
verify and debit leases. The [standalone approval tool](key-approval-ux.md)
uses OpenSSH for signing even when firmware hints suggest a newer
transaction preview feature. Don't assume the key displays the request.

A compromised terminal can misrepresent what you're signing. A same-user
process can interfere with the guard or its local replay history. Touch
cannot protect against a misleading prompt, a compromised administrator
or a disabled guard. See [residual risks](key-approval.md#residual-risks).

### If a key goes missing

Use the [recovery guide](key-approval-recovery.md) to identify and revoke
the lost key, remove its entry and enroll a replacement. Review outstanding
leases and revoke any you no longer need. Read back the roster and test
the replacement before putting the spare away again.

## Human approval and automated signing

| Role | Hardware and interface | What authorizes a signature |
| --- | --- | --- |
| Live human-in-the-loop (HITL) approvals | OpenSSH FIDO2 with a compatible YubiKey 5, another FIDO2 key or a tested pico-fido build | A person touches the key for each approval or lease grant. |
| Planned programmatic signing | SmartCard-HSM through OpenSC and PKCS#11 | A service would sign code, releases or certificate authority (CA) requests under its signing policy, with DKEK backups for recovery. |

I have personally tested [mcarey42/pico2hsm](https://github.com/mcarey42/pico2hsm)
and vouch for its use in the planned hardware security module (HSM) code
signing work. That firmware serves a separate purpose from pico-fido.
Keep automated signing keys and their Device Key Encryption Key (DKEK)
backups separate from human approval credentials. An automated signature
provides no evidence that a person reviewed an agent's request.

Track the proposed HSM work in
[SAFO #1393](https://github.com/ChiefGyk3D/scrum-around-and-find-out/issues/1393)
and [SHIT #483](https://github.com/ChiefGyk3D/Strategic-Herding-of-IT-Tasks/issues/483).

## Optional purchase links

As an Amazon Associate I earn from qualifying purchases.

- [YubiKey 5C NFC (YubiKey 5 Series)](https://amzn.to/3PSRPp7) (affiliate link)
- [Waveshare RP2350-Zero (RP2350)](https://link.amazon/B040hssCp) (affiliate link)

The product and firmware references above and Section 5 of the
[Amazon Associates Operating Agreement](https://affiliate-program.amazon.com/help/operating/agreement)
were checked on 2027-01-02 UTC.
