#!/usr/bin/env node
'use strict';

// Builds the plugin, bumps its version, and packages a NEW archive under dist/.
// Previous archives are never deleted or overwritten.

const {execSync} = require('child_process');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');

const root = path.resolve(__dirname, '..');
const bumpKind = process.argv[2] || 'patch';

if (!['patch', 'minor', 'major'].includes(bumpKind)) {
    console.error(`Invalid bump type "${bumpKind}". Use: patch (default), minor, or major.`);
    process.exit(1);
}

function readJson(relativePath) {
    return JSON.parse(fs.readFileSync(path.join(root, relativePath), 'utf8'));
}

function writeJson(relativePath, data, indent) {
    fs.writeFileSync(path.join(root, relativePath), `${JSON.stringify(data, null, indent)}\n`);
}

function bumpVersion(version, kind) {
    const match = /^(\d+)\.(\d+)\.(\d+)$/.exec(version);
    if (!match) {
        throw new Error(`Unsupported version "${version}". Expected MAJOR.MINOR.PATCH.`);
    }
    let [, major, minor, patch] = match.map(Number);
    if (kind === 'major') {
        major += 1;
        minor = 0;
        patch = 0;
    } else if (kind === 'minor') {
        minor += 1;
        patch = 0;
    } else {
        patch += 1;
    }
    return `${major}.${minor}.${patch}`;
}

function run(command, cwd, env = {}) {
    console.log(`\n> ${command}`);
    execSync(command, {
        cwd,
        stdio: 'inherit',
        env: {...process.env, ...env},
    });
}

function tarOctal(value, length) {
    return `${value.toString(8).padStart(length - 1, '0')}\0`;
}

function tarHeader(name, size, mode, mtimeMs) {
    const header = Buffer.alloc(512, 0);
    header.write(name, 0, 100, 'utf8');
    header.write(tarOctal(mode, 8), 100, 8, 'ascii');
    header.write(tarOctal(0, 8), 108, 8, 'ascii');
    header.write(tarOctal(0, 8), 116, 8, 'ascii');
    header.write(tarOctal(size, 12), 124, 12, 'ascii');
    header.write(tarOctal(Math.floor(mtimeMs / 1000), 12), 136, 12, 'ascii');
    header.write('        ', 148, 8, 'ascii');
    header.write('0', 156, 1, 'ascii');
    header.write('ustar\0', 257, 6, 'ascii');
    header.write('00', 263, 2, 'ascii');

    let checksum = 0;
    for (const byte of header) {
        checksum += byte;
    }
    header.write(`${checksum.toString(8).padStart(6, '0')}\0 `, 148, 8, 'ascii');
    return header;
}

// Builds a .tar.gz with explicit Unix permissions and a top-level plugin folder.
// Windows tar cannot set the executable bit, which makes Mattermost fail with
// "fork/exec ...: permission denied".
function createTarGz(outputPath, pluginFolder, entries) {
    const blocks = [];
    for (const entry of entries) {
        const data = fs.readFileSync(path.join(root, entry.path));
        const mtimeMs = fs.statSync(path.join(root, entry.path)).mtimeMs;
        blocks.push(tarHeader(`${pluginFolder}/${entry.path}`, data.length, entry.mode, mtimeMs));
        blocks.push(data);
        const padding = (512 - (data.length % 512)) % 512;
        if (padding > 0) {
            blocks.push(Buffer.alloc(padding, 0));
        }
    }
    blocks.push(Buffer.alloc(1024, 0));

    fs.writeFileSync(outputPath, zlib.gzipSync(Buffer.concat(blocks), {level: 9}));
}

const plugin = readJson('plugin.json');
const currentVersion = plugin.version;
const nextVersion = bumpVersion(currentVersion, bumpKind);

const archiveName = `${plugin.id}-${nextVersion}-linux-amd64.tar.gz`;
const archivePath = path.join(root, 'dist', archiveName);
if (fs.existsSync(archivePath)) {
    console.error(`Refusing to overwrite existing archive: dist/${archiveName}`);
    console.error('Bump the version manually or choose a different bump type.');
    process.exit(1);
}

console.log(`Building ${plugin.id} ${currentVersion} -> ${nextVersion}`);

// Build everything first so a failed build does not leave a bumped version behind.
run('npm run build', path.join(root, 'webapp'));
run('go build -o server/dist/plugin-linux-amd64 ./server', root, {
    GOOS: 'linux',
    GOARCH: 'amd64',
    CGO_ENABLED: '0',
});

plugin.version = nextVersion;
writeJson('plugin.json', plugin, 4);

const webappPackage = readJson('webapp/package.json');
webappPackage.version = nextVersion;
writeJson('webapp/package.json', webappPackage, 2);

if (fs.existsSync(path.join(root, 'webapp', 'package-lock.json'))) {
    const lock = readJson('webapp/package-lock.json');
    lock.version = nextVersion;
    if (lock.packages && lock.packages['']) {
        lock.packages[''].version = nextVersion;
    }
    writeJson('webapp/package-lock.json', lock, 2);
}

fs.mkdirSync(path.join(root, 'dist'), {recursive: true});
createTarGz(archivePath, plugin.id, [
    {path: 'plugin.json', mode: 0o644},
    {path: 'server/dist/plugin-linux-amd64', mode: 0o755},
    {path: 'webapp/dist/main.js', mode: 0o644},
]);

console.log(`\nPackaged dist/${archiveName}`);
console.log('Previous archives in dist/ were left untouched.');
