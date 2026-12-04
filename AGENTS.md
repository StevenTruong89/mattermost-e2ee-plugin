# Agent Guidelines

## Builds and releases

- Every build that produces a distributable plugin must increment the version in `plugin.json` (and the mirrored `webapp/package.json` / `webapp/package-lock.json` versions) by one patch level unless a different bump is explicitly requested.
- Never delete or overwrite previous release archives in `dist/`. Each build produces a new `dist/com.mattermost.e2ee-<version>-linux-amd64.tar.gz` and leaves older archives in place.
- Use the build script instead of bumping by hand:

  ```bash
  node scripts/build.js          # patch bump (default)
  node scripts/build.js minor    # or major
  ```

  The script builds the webapp and Linux server first, bumps the version only after a successful build, then packages the new archive.
- Release archives must contain a top-level `com.mattermost.e2ee/` folder, and `com.mattermost.e2ee/server/dist/plugin-linux-amd64` must be mode `0755`. Windows tar silently drops the Unix executable bit (causing `fork/exec ...: permission denied`), so `scripts/build.js` writes the tar header itself instead of calling `tar`.
- Do not run the release build merely to typecheck. Use `npm run typecheck` in `webapp/` and `go test ./...` for verification.
