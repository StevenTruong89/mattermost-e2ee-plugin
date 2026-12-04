# Mattermost End-to-End Encryption (E2EE) Plugin

Zero-knowledge End-to-End Encryption for Mattermost channels and direct messages using WebCrypto (`ECDH P-256` + `AES-GCM-256`).

All encryption and decryption happens strictly in the user's browser. The Mattermost server only stores public keys, wrapped channel keys, and optional passphrase-encrypted private key backups.

## Features

- **Client-side cryptography**: Uses the browser's WebCrypto API (`ECDH P-256` for key exchange, `AES-GCM-256` for message encryption).
- **Zero-knowledge server**: Plaintext messages and unencrypted private keys never leave the client.
- **Encrypted key backup**: Optional passphrase-encrypted private key backup stored on the server (configurable via plugin settings).
- **Custom post rendering**: Dedicated React components for composing and rendering encrypted posts.

## Project Structure

```text
mattermost-e2ee-plugin/
├── plugin.json                 # Mattermost plugin manifest & settings schema
├── go.mod                      # Go module definition (Go 1.25.1)
├── go.sum                      # Go dependency checksums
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
            └── keystore.ts     # Client-side key storage management
```

## Requirements

- **Mattermost Server**: `>= 7.0.0`
- **Go**: `1.25.1` (for building the server)
- **Node.js & npm**: For building the webapp

## Configuration

In the Mattermost **System Console > Plugins > End-to-End Encryption (E2EE)**:

- **Allow Encrypted Key Backup** (`AllowEncryptedBackup`, default: `true`): Allow users to store a passphrase-encrypted backup of their private key on the server.

## Development & Build

### Webapp

```bash
cd webapp
npm install
npm run typecheck   # Run TypeScript type checking
npm run build       # Production build -> webapp/dist/main.js
npm run dev         # Watch mode for development
```

### Server

```bash
# Run unit tests
go test ./...

# Build server binary for Linux amd64
GOOS=linux GOARCH=amd64 go build -o server/dist/plugin-linux-amd64 ./server
```

## Installation

1. Build both the server binary and webapp bundle (or use the pre-built archive in `dist/`).
2. In Mattermost, go to **System Console > Plugins > Plugin Management**.
3. Upload the `.tar.gz` bundle from `dist/` (e.g., `com.mattermost.e2ee-1.0.0-linux-amd64.tar.gz`).
4. Enable the plugin.
