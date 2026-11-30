// Immutable, content-addressed local blob store for one guarded generation.
// Callers must create and verify the owning generation before constructing it.
import { closeSync, constants, existsSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { Blob } from '@aztec-labs/blob-lib';

function syncDir(path) { const fd = openSync(path, constants.O_RDONLY | constants.O_DIRECTORY); try { fsyncSync(fd); } finally { closeSync(fd); } }
export class DurableBlobStore {
  constructor(directory, generation, create) {
    this.directory = directory;
    if (create) { mkdirSync(directory, { mode: 0o700 }); syncDir(join(directory, '..')); }
    const stat = lstatSync(directory);
    if (!stat.isDirectory() || stat.isSymbolicLink() || (stat.mode & 0o077) || stat.uid !== process.getuid()) throw Error('unsafe blob directory');
    const marker = join(directory, 'generation');
    if (create) this.writeExclusive(marker, Buffer.from(generation + '\n'));
    if (readFileSync(marker, 'utf8') !== generation + '\n') throw Error('blob generation mismatch');
  }
  writeExclusive(path, contents) {
    const fd = openSync(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
    try { writeFileSync(fd, contents); fsyncSync(fd); } finally { closeSync(fd); }
    syncDir(this.directory);
  }
  key(hash) {
    if (!Buffer.isBuffer(hash) || hash.length !== 32) throw Error('invalid blob hash');
    return hash.toString('hex');
  }
  async getBlobsByHashes(hashes) {
    const result = [];
    for (const hash of hashes) {
      const key = this.key(hash), path = join(this.directory, key);
      if (!existsSync(path)) continue;
      const stat = lstatSync(path);
      if (!stat.isFile() || stat.isSymbolicLink() || (stat.mode & 0o077) || stat.uid !== process.getuid()) throw Error('unsafe blob file');
      const raw = readFileSync(path), blob = Blob.fromBuffer(raw);
      if (!blob.toBuffer().equals(raw) || this.key(blob.getEthVersionedBlobHash()) !== key || !(await Blob.fromBlobBuffer(blob.data)).commitment.equals(blob.commitment)) throw Error('corrupt or mismatched blob');
      result.push(blob);
    }
    return result;
  }
  async addBlobs(blobs) {
    for (const blob of blobs) {
      const hash = blob.getEthVersionedBlobHash(), key = this.key(hash), path = join(this.directory, key);
      const raw = blob.toBuffer();
      if (!(await Blob.fromBlobBuffer(blob.data)).commitment.equals(blob.commitment)) throw Error('invalid blob commitment');
      if (existsSync(path)) {
        const existing = await this.getBlobsByHashes([hash]);
        if (existing.length !== 1 || !existing[0].toBuffer().equals(raw)) throw Error('conflicting blob bytes');
      } else this.writeExclusive(path, raw);
    }
  }
}
