# Set up model approval with a hardware key

These are owner-operated steps. They modify the trust files and the guard configuration. Keep the existing token method
enabled if access without the key is needed. The key needs a PIN and a touch; enroll a second key for recovery if desired.

1. Enroll the attached security key. Choose an absolute path for its local key handle and set a passphrase when prompted.
   This creates a handle and a public key; the signing secret stays on the hardware. Do not overwrite an existing key.

   ```sh
   ssh-keygen -t ed25519-sk -O verify-required -f "$HOME/.ssh/safo-model-approval"
   ```

2. Create the trust directory and files as root. If either file already exists, preserve it and append the new signer
   through your normal reviewed root edit; do not overwrite the revocation list. Each signer has a unique lowercase
   label. The namespace restriction is required. The files must be regular files owned by root, not writable by group
   or others, and their parent directories must be owned by root or the current user and not writable by others.

   For a first installation, after confirming both files do not exist:

   ```sh
   sudo install -d -o root -g root -m 0755 /etc/safo
   sudo sh -c 'set -C; umask 022; printf "# safo: owner require-pin\nowner namespaces=\"safo-model-approval-v1\" " > /etc/safo/model-allowed-signers'
   sudo sh -c 'cat "$1" >> /etc/safo/model-allowed-signers' sh "$HOME/.ssh/safo-model-approval.pub"
   sudo sh -c 'set -C; umask 022; : > /etc/safo/model-revoked-signers'
   sudo chown root:root /etc/safo/model-allowed-signers /etc/safo/model-revoked-signers
   sudo chmod 0644 /etc/safo/model-allowed-signers /etc/safo/model-revoked-signers
   sudo ls -l /etc/safo/model-allowed-signers /etc/safo/model-revoked-signers
   sudo cat /etc/safo/model-allowed-signers /etc/safo/model-revoked-signers
   ```

   To revoke a key, add its public key or SHA256 fingerprint to the revocation file with a reviewed root edit. An empty
   revocation file is valid; a missing or unreadable file refuses key approval.

3. Back up the guard configuration before editing it. Add the following under the existing `hooks` mapping, replacing
   an existing `approval_methods` entry if present; do not create a second `hooks` mapping. Both methods are already the
   default when this entry is absent. Use only `key` to disable the token, or only `token` to disable key approvals.

   ```sh
   mkdir -p "$HOME/safo-config-backup"
   cp -p "$HOME/.config/safo/agents.yaml" "$HOME/safo-config-backup/agents.yaml"
   ```

   ```diff
    hooks:
   +  approval_methods: [key, token]
   ```

   After the owner applies the edit, read it back:

   ```sh
   cat "$HOME/.config/safo/agents.yaml"
   ```

4. In the terminal used to approve, point SAFO at the absolute path of the key handle and issue the approval:

   ```sh
   export SAFO_APPROVAL_KEY="$HOME/.ssh/safo-model-approval"
   safo approve opus --reason "Explain the need for this model"
   ```

   Enter the PIN and touch the key when prompted. The command prints an identifier, model and expiry, not the reason.
   The signed canonical text binds the model, expiry, nonce and reason digest, with a maximum 15-minute lifetime. One
   matching gated dispatch consumes it; it is not bound to a session or brief. Verification or storage failure refuses
   key approval for gated models. Ungated work is unaffected, and the token remains available if enabled.
