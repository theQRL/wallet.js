import { expect } from 'chai';
import { shake256 } from '@noble/hashes/sha3.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { Seed, ExtendedSeed } from '../../src/wallet/common/seed.js';
import { SEED_SIZE, EXTENDED_SEED_SIZE } from '../../src/wallet/common/constants.js';
import { getDescriptorBytes, Descriptor } from '../../src/wallet/common/descriptor.js';
import { WalletType } from '../../src/wallet/common/wallettype.js';

function buildSeedBytes() {
  return Uint8Array.from(Array.from({ length: SEED_SIZE }, (_, i) => i));
}

function buildDescriptorBytes(metadata = [0, 0]) {
  return getDescriptorBytes(WalletType.ML_DSA_87, metadata);
}

describe('wallet/common/seed', () => {
  describe('Seed', () => {
    it('creates from hex with separators', () => {
      const seedBytes = buildSeedBytes();
      const seedHex = Array.from(seedBytes)
        .map((b) => b.toString(16).padStart(2, '0'))
        .join(':');
      const seed = Seed.from(`0x${seedHex}`);
      expect(seed.toBytes()).to.deep.equal(seedBytes);
    });

    it('hashSHAKE256_32 and hashSHAKE256_96 are SHAKE256(descriptor || seed)', () => {
      const seedBytes = buildSeedBytes();
      const seed = new Seed(seedBytes);
      const desc = new Descriptor(buildDescriptorBytes());
      const input = new Uint8Array(EXTENDED_SEED_SIZE);
      input.set(desc.toBytes(), 0);
      input.set(seedBytes, 3);
      expect(seed.hashSHAKE256_32(desc)).to.deep.equal(Uint8Array.from(shake256(input, { dkLen: 32 })));
      expect(seed.hashSHAKE256_96(desc)).to.deep.equal(Uint8Array.from(shake256(input, { dkLen: 96 })));
      // Not the bare-seed hash: the descriptor is part of the input.
      expect(seed.hashSHAKE256_32(desc)).to.not.deep.equal(Uint8Array.from(shake256(seedBytes, { dkLen: 32 })));
    });

    it('matches the spec known-answer vectors', () => {
      // Computed independently with Python:
      // hashlib.shake_256(bytes.fromhex(descriptor + seed)).hexdigest(n)
      const seed = Seed.from(
        'f29f58aff0b00de2844f7e20bd9eeaacc379150043beeb328335817512b29fbb7184da84a092f842b2a06d72a24a5d28'
      );
      expect(bytesToHex(seed.hashSHAKE256_32(Descriptor.from('010000')))).to.equal(
        '6c5e4ee9d432d2a7b8bc8340f483df360228201964baa46d964b8f30032a4a1d'
      );
      // The reserved SPHINCS+ descriptor 000000 is not constructible, so
      // forge it on a Descriptor instance.
      const sphincs = new Descriptor(buildDescriptorBytes());
      sphincs.bytes[0] = 0;
      expect(bytesToHex(seed.hashSHAKE256_96(sphincs))).to.equal(
        '5546e229d5b1c49550665ddaa20cf22b4c3785e31b51fc4d90014dcc26f29bdf' +
          '1fb04082b4826a418b8e6d311a971401311394a5bb67543c8fba31ce91cd675b' +
          'dd5e9e6fa3e7e4d382c0cb4cb3d15ea080fd5ac09b424860366d0f79481d5b0e'
      );
    });

    it('output depends on every descriptor byte', () => {
      const seed = new Seed(buildSeedBytes());
      const desc = new Descriptor(buildDescriptorBytes());
      const base32 = bytesToHex(seed.hashSHAKE256_32(desc));
      const base96 = bytesToHex(seed.hashSHAKE256_96(desc));
      const seen = new Set([base32]);
      [0, 1, 2].forEach((i) => {
        const other = new Descriptor(buildDescriptorBytes());
        other.bytes[i] ^= 1;
        const got = bytesToHex(seed.hashSHAKE256_32(other));
        expect(seen.has(got)).to.equal(false);
        seen.add(got);
        expect(bytesToHex(seed.hashSHAKE256_96(other))).to.not.equal(base96);
      });
    });

    it('returns a fresh Uint8Array of the fixed size', () => {
      const seed = new Seed(buildSeedBytes());
      const desc = new Descriptor(buildDescriptorBytes());
      const a = seed.hashSHAKE256_32(desc);
      const b = seed.hashSHAKE256_32(desc);
      expect(a).to.be.instanceOf(Uint8Array);
      expect(a.length).to.equal(32);
      expect(seed.hashSHAKE256_96(desc).length).to.equal(96);
      expect(a).to.not.equal(b);
      a.fill(0);
      expect(b).to.deep.equal(seed.hashSHAKE256_32(desc));
    });

    it('rejects anything but a Descriptor instance', () => {
      const seed = new Seed(buildSeedBytes());
      [undefined, null, 32, '010000', buildDescriptorBytes(), [1, 0, 0], { bytes: buildDescriptorBytes() }].forEach(
        (desc) => {
          expect(() => seed.hashSHAKE256_32(desc)).to.throw(
            'hashSHAKE256_32: descriptor must be a Descriptor instance'
          );
          expect(() => seed.hashSHAKE256_96(desc)).to.throw(
            'hashSHAKE256_96: descriptor must be a Descriptor instance'
          );
        }
      );
    });

    it('has no variable-length or descriptor-less derivation', () => {
      expect(new Seed(buildSeedBytes()).hashSHAKE256).to.equal(undefined);
    });

    it('no longer exposes the removed SHA-256 derivation', () => {
      expect(new Seed(buildSeedBytes()).hashSHA256).to.equal(undefined);
    });

    it('throws on invalid sizes', () => {
      expect(() => new Seed(Uint8Array.from([1]))).to.throw(`Seed must be ${SEED_SIZE} bytes`);
      expect(() => Seed.from('0xdead')).to.throw(`Seed: expected ${SEED_SIZE} bytes, got 2`);
    });

    it('zeroize clears internal bytes', () => {
      const seedBytes = buildSeedBytes();
      const seed = new Seed(seedBytes);
      seed.zeroize();
      const zeros = new Uint8Array(SEED_SIZE);
      expect(seed.toBytes()).to.deep.equal(zeros);
    });
  });

  describe('ExtendedSeed', () => {
    it('constructs from descriptor + seed', () => {
      const descBytes = buildDescriptorBytes();
      const desc = new Descriptor(descBytes);
      const seedBytes = buildSeedBytes();
      const seed = new Seed(seedBytes);

      const ext = ExtendedSeed.newExtendedSeed(desc, seed);
      const expectedBytes = Uint8Array.from([...descBytes, ...seedBytes]);

      expect(ext.toBytes()).to.deep.equal(expectedBytes);
      expect(ext.getDescriptorBytes()).to.deep.equal(descBytes);
      expect(ext.getSeedBytes()).to.deep.equal(seedBytes);
      expect(ext.getDescriptor().toBytes()).to.deep.equal(descBytes);
      expect(ext.getSeed().toBytes()).to.deep.equal(seedBytes);
    });

    it('accepts hex input with prefix/separators', () => {
      const seedBytes = buildSeedBytes();
      const descBytes = buildDescriptorBytes();
      const combined = Uint8Array.from([...descBytes, ...seedBytes]);
      const withSeparators = Array.from(combined)
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('_');

      const ext = ExtendedSeed.from(`0X${withSeparators}`);

      expect(ext.toBytes()).to.deep.equal(combined);
      expect(ext.getDescriptorBytes()).to.deep.equal(descBytes);
      expect(ext.getSeedBytes()).to.deep.equal(seedBytes);
      expect(ext.getDescriptor().toBytes()).to.deep.equal(descBytes);
      expect(ext.getSeed().toBytes()).to.deep.equal(seedBytes);
    });

    it('throws on invalid wallet type descriptor', () => {
      expect(() => new ExtendedSeed(Array.from({ length: EXTENDED_SEED_SIZE }, (_, i) => i))).to.throw(
        'Invalid wallet type in descriptor'
      );
    });

    it('rejects non-zero reserved descriptor metadata (TOB-QRLLIB-3, go-qrllib parity)', () => {
      // An extended seed imported from a tool that wrote non-zero metadata
      // would derive an address invalid to go-qrllib/rust-qrllib nodes —
      // reject it at the boundary instead of building an unspendable wallet.
      const bytes = new Uint8Array(EXTENDED_SEED_SIZE);
      bytes[0] = WalletType.ML_DSA_87;
      bytes[1] = 0x01;
      expect(() => new ExtendedSeed(bytes)).to.throw('Descriptor metadata bytes are reserved and must be zero');
      bytes[1] = 0;
      bytes[2] = 0xff;
      expect(() => new ExtendedSeed(bytes)).to.throw('Descriptor metadata bytes are reserved and must be zero');
      bytes[2] = 0;
      expect(() => new ExtendedSeed(bytes)).to.not.throw();
    });

    it('throws on invalid sizes', () => {
      expect(() => new ExtendedSeed(Uint8Array.from([1]))).to.throw(`ExtendedSeed must be ${EXTENDED_SEED_SIZE} bytes`);
      expect(() => ExtendedSeed.from('0xdead')).to.throw(`ExtendedSeed: expected ${EXTENDED_SEED_SIZE} bytes, got 2`);
    });

    it('zeroize clears internal bytes', () => {
      const descBytes = buildDescriptorBytes();
      const desc = new Descriptor(descBytes);
      const seedBytes = buildSeedBytes();
      const seed = new Seed(seedBytes);
      const ext = ExtendedSeed.newExtendedSeed(desc, seed);
      ext.zeroize();
      const zeros = new Uint8Array(EXTENDED_SEED_SIZE);
      expect(ext.toBytes()).to.deep.equal(zeros);
    });
  });
});
