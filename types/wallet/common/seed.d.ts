export class Seed {
    /**
     * Constructor: accepts hex string / Uint8Array / Buffer / number[].
     * @param {string|Uint8Array|Buffer|number[]} input
     * @returns {Seed}
     */
    static from(input: string | Uint8Array | Buffer | number[]): Seed;
    /**
     * @param {Uint8Array} bytes Exactly 48 bytes.
     * @throws {Error} If size mismatch.
     */
    constructor(bytes: Uint8Array);
    bytes: Uint8Array<ArrayBuffer>;
    /**
     * ML-DSA-87 key seed: `SHAKE256(descriptor || seed, 32)`.
     *
     * The input is the wallet's full 3-byte descriptor followed by the raw
     * 48 seed bytes (51 bytes, no other prefix or separator). Matches
     * go-qrllib's `Seed.HashSHAKE256_32`.
     *
     * @param {Descriptor} descriptor The descriptor of the wallet the key
     *   seed is derived for.
     * @returns {Uint8Array} 32 bytes.
     * @throws {Error} If descriptor is not a Descriptor instance.
     */
    hashSHAKE256_32(descriptor: Descriptor): Uint8Array;
    /**
     * SPHINCS+-256s key seed: `SHAKE256(descriptor || seed, 96)`. The
     * SPHINCS+ wallet type is reserved and this library has no wallet for it.
     * Matches go-qrllib's `Seed.HashSHAKE256_96`.
     *
     * @param {Descriptor} descriptor The descriptor of the wallet the key
     *   seed is derived for.
     * @returns {Uint8Array} 96 bytes.
     * @throws {Error} If descriptor is not a Descriptor instance.
     */
    hashSHAKE256_96(descriptor: Descriptor): Uint8Array;
    /**
     * Copy of internal seed bytes.
     * @returns {Uint8Array}
     */
    toBytes(): Uint8Array;
    /**
     * Best-effort zeroize internal seed bytes.
     */
    zeroize(): void;
    /**
     * Redacted JSON shape used by `JSON.stringify`. Raw seed bytes are
     * never serialized; callers must explicitly call `toBytes()`.
     * @returns {{type: string, redacted: true}}
     */
    toJSON(): {
        type: string;
        redacted: true;
    };
}
export class ExtendedSeed {
    /**
     * Build from components.
     * @param {Descriptor} desc
     * @param {Seed} seed
     * @returns {ExtendedSeed}
     */
    static newExtendedSeed(desc: Descriptor, seed: Seed): ExtendedSeed;
    /**
     * Constructor: accepts hex string / Uint8Array / Buffer / number[].
     * @param {string|Uint8Array|Buffer|number[]} input
     * @returns {ExtendedSeed}
     */
    static from(input: string | Uint8Array | Buffer | number[]): ExtendedSeed;
    /**
     * Layout: [3 bytes descriptor] || [48 bytes seed].
     * @param {Uint8Array} bytes Exactly 51 bytes.
     * @throws {Error} If size mismatch, invalid wallet type, or non-zero
     *   reserved descriptor metadata bytes (1–2) — matching go-qrllib
     *   descriptor validation.
     */
    constructor(bytes: Uint8Array);
    /** @private @type {Uint8Array} */
    private bytes;
    /**
     * @returns {Descriptor}
     */
    getDescriptor(): Descriptor;
    /**
     * @returns {Uint8Array} Descriptor(3 bytes).
     */
    getDescriptorBytes(): Uint8Array;
    /**
     * @returns {Uint8Array} Seed bytes(48 bytes).
     */
    getSeedBytes(): Uint8Array;
    /**
     * @returns {Seed}
     */
    getSeed(): Seed;
    /**
     * Copy of internal seed bytes.
     * @returns {Uint8Array}
     */
    toBytes(): Uint8Array;
    /**
     * Best-effort zeroize internal extended seed bytes.
     */
    zeroize(): void;
    /**
     * Redacted JSON shape used by `JSON.stringify`. Raw bytes are never
     * serialized; callers must explicitly call `toBytes()`.
     * @returns {{type: string, redacted: true}}
     */
    toJSON(): {
        type: string;
        redacted: true;
    };
}
import { Descriptor } from './descriptor.js';
//# sourceMappingURL=seed.d.ts.map