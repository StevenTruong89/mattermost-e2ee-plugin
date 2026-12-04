# Mattermost End-to-End Encryption (E2EE) Plugin

Zero-knowledge End-to-End Encryption for Mattermost private channels, group messages, and direct messages using WebCrypto (`ECDH P-256` + `AES-GCM-256`).

All encryption and decryption happens strictly in the user's browser. The Mattermost server only stores public keys, per-recipient wrapped channel keys, and optional passphrase-encrypted private key backups.

## Features

- **Client-side cryptography**: Uses the browser's WebCrypto API (`ECDH P-256` for key exchange, `AES-GCM-256` for message encryption).
- **Zero-knowledge server**: Plaintext messages and unencrypted private keys never leave the client.
- **Private channels and DMs only**: Public channels can never be encrypted. The server rejects E2EE enablement for public channels and reports them as unencrypted even if an older version stored an enabled state.
- **Channel-admin control**: In private channels, only channel admins (or team/system admins with `manage_channel_roles`) can enable E2EE. DMs and group messages have no channel admin, so any member can enable it.
- **Encrypted key backup**: Optional passphrase-encrypted private key backup stored on the server (configurable via plugin settings).
- **Local key file**: Export a passphrase-encrypted identity key file to your computer and restore it on another browser or machine, without involving the server.
- **Custom post rendering**: Dedicated React components for composing and rendering encrypted posts.

## How It Works

1. **Identity key** — Each browser generates an ECDH P-256 keypair. The private key stays in IndexedDB; the public JWK and a SHA-256 fingerprint are published to the server.
2. **Channel key** — Each encrypted channel gets a random AES-GCM-256 key. The key is wrapped separately for every recipient using an ephemeral ECDH P-256 exchange and HKDF-SHA256, then stored server-side per user.
3. **Messages** — Message text is encrypted with AES-GCM-256 and a fresh 96-bit IV. The post is stored as the custom type `custom_e2ee` with a placeholder body and `iv`/`ciphertext` in its props.
4. **Backups** — The identity keypair is encrypted with a passphrase using PBKDF2-HMAC-SHA256 (200,000 iterations) and AES-GCM-256. Backups can be stored on the server or downloaded as a local JSON key file.

## Channel Support

| Channel type | Can E2EE be enabled? | Who can enable it |
|---|---|---|
| Public (`O`) | No | — |
| Private (`P`) | Yes | Channel admins (and team/system admins) |
| Direct (`D`) | Yes | Any member |
| Group (`G`) | Yes | Any member |

The server enforces these rules; the modal reflects them through the `can_enable` field.

## Project Structure

```text
mattermost-e2ee-plugin/
├── plugin.json                 # Mattermost plugin manifest & settings schema
├── go.mod                      # Go module definition (Go 1.25.1)
├── go.sum                      # Go dependency checksums
├── AGENTS.md                   # Build and release rules
├── scripts/
│   └── build.js                # Version-bumping release build & packaging
├── dist/                       # Packaged plugin release bundles (.tar.gz)
├── server/                     # Go backend plugin
│   ├── main.go                 # Plugin entry point
│   ├── plugin.go               # Plugin lifecycle & configuration hooks
│   ├── api.go                  # HTTP API handlers (keys, wrapped channel keys, backups)
│   ├── plugin_test.go          # Server unit tests
│   └── dist/                   # Compiled server binaries (e.g., plugin-linux-amd64)
└── webapp/                     # TypeScript / React frontend plugin
    ├── package.json            # Webapp dependencies & npm scripts
    ├── tsconfig.json           # TypeScript configuration
    ├── webpack.config.js       # Webpack bundler configuration
    ├── dist/                   # Compiled webapp bundle (main.js)
    └── src/
        ├── index.tsx           # Webapp plugin registration & entry point
        ├── api/
        │   └── client.ts       # HTTP client for plugin server endpoints
        ├── components/
        │   ├── E2EEModal.tsx   # Key management & E2EE setup modal
        │   └── E2EEPost.tsx    # Encrypted post renderer
        └── crypto/
            ├── e2ee.ts         # WebCrypto ECDH & AES-GCM operations
            ├── keyfile.ts      # Local encrypted key-file format
            └── keystore.ts     # Client-side key storage management
```

## Requirements

- **Mattermost Server**: `>= 7.0.0`
- **Clients**: Desktop and Web. The Mattermost Mobile app cannot encrypt or decrypt E2EE messages.
- **Go**: `1.25.1` (for building the server)
- **Node.js & npm**: For building the webapp

## Configuration

In the Mattermost **System Console > Plugins > End-to-End Encryption (E2EE)**:

- **Allow Encrypted Key Backup** (`AllowEncryptedBackup`, default: `true`): Allow users to store a passphrase-encrypted backup of their private key on the server. Local key files are always available.

## Usage

1. Click the lock icon in the channel header to open **E2EE Settings**.
2. Click **Generate Identity Key** if this browser has no identity yet. The public key is published automatically.
3. To enable encryption:
   - In a **private channel**, the channel admin clicks **Enable E2EE**.
   - In a **DM or group message**, any member can click **Enable E2EE**.
   - Public channels show an error and cannot be enabled.
4. After enabling, click **Share Key with Members** so members who have published public keys receive a wrapped copy of the channel key. New members need this step after joining.
5. Send messages normally. In encrypted channels they are stored and displayed as encrypted.

## Key Backup & Restore

Open **E2EE Settings** from the channel header, enter a passphrase, then choose:

- **Backup to Server / Restore from Server** — stores or loads the passphrase-encrypted backup through the plugin API (requires `AllowEncryptedBackup`).
- **Save to File / Restore from File** — downloads or reads a `mattermost-e2ee-key-<fingerprint>.json` file on your computer. The file contains the public key plus a PBKDF2/AES-GCM encrypted private key, so the passphrase is required to restore it.

Always use the same passphrase that was set when the backup or file was created.

## Server API

All endpoints live under `/plugins/com.mattermost.e2ee/api/v1` and require an authenticated Mattermost user. Channel endpoints additionally require channel membership.

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/keys/public` | Publish or update the caller's public key |
| `GET` | `/keys/public?user_ids=a,b` | Fetch public keys for one or more users |
| `POST` | `/keys/backup` | Store the caller's encrypted private-key backup |
| `GET` | `/keys/backup` | Load the caller's encrypted private-key backup |
| `GET` | `/channels/{id}/status` | Read E2EE status plus `can_enable` for the caller |
| `POST` | `/channels/{id}/status` | Enable/disable E2EE (permission rules above) |
| `POST` | `/channels/{id}/keys` | Store wrapped channel keys for recipients |
| `GET` | `/channels/{id}/keys/me` | Fetch the caller's wrapped channel key |

## Security Notes & Limitations

- **No out-of-band key verification.** Fingerprints are displayed, but public keys are not signed or pinned. A malicious server could substitute a public key; compare fingerprints manually for high-assurance use.
- **Message text only.** Attachments, message edits, reactions, and other post metadata are not encrypted.
- **Mobile cannot decrypt.** E2EE messages are only readable in the Desktop and Web clients.
- **History stays as-is.** Messages sent before E2EE was enabled remain plaintext, and disabling E2EE does not delete stored ciphertext.
- **Identity rotation does not re-wrap channel keys.** Rotating the identity key publishes a new public key but does not migrate existing wrapped channel keys.
- **One channel key per channel.** Key versioning and automatic rotation are not implemented.

## Development & Build

### Release build (recommended)

```bash
node scripts/build.js          # patch bump (default)
node scripts/build.js minor    # minor or major bump
```

The script builds the webapp and the Linux server, increments the version in `plugin.json`, `webapp/package.json`, and `webapp/package-lock.json` **after** a successful build, then packages `dist/com.mattermost.e2ee-<version>-linux-amd64.tar.gz`. Existing archives in `dist/` are never deleted or overwritten.

Archives are written with a top-level `com.mattermost.e2ee/` folder and set the server binary to mode `0755`, so Mattermost can execute it after extraction.

### Individual steps

```bash
cd webapp
npm install
npm run typecheck   # Run TypeScript type checking
npm run build       # Production build -> webapp/dist/main.js
npm run dev         # Watch mode for development
```

```bash
# Run unit tests
go test ./...

# Build server binary for Linux amd64
GOOS=linux GOARCH=amd64 go build -o server/dist/plugin-linux-amd64 ./server
```

## Installation

1. Build the plugin (or use an archive from `dist/`). Only `linux-amd64` is currently packaged.
2. In Mattermost, go to **System Console > Plugins > Plugin Management**.
3. Upload `dist/com.mattermost.e2ee-<version>-linux-amd64.tar.gz`.
4. Enable the plugin.
