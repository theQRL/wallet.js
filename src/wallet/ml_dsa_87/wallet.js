/**
 * ML-DSA-87 Wallet object encapsulating descriptor, seeds and keypair.
 * @module wallet/ml_dsa_87/wallet
 */

import { bytesToHex } from '@noble/hashes/utils.js';
import { CryptoPublicKeyBytes, CryptoSecretKeyBytes, validatePublicKey, validateSecretKey } from '@theqrl/mldsa87';
import { randomBytes } from '../../utils/random.js';
import { mnemonicToBin, binToMnemonic } from '../misc/mnemonic.js';
import { getAddressFromPKAndDescriptor, addressToString } from '../common/address.js';
import { signingContext } from '../common/context.js';
import { Descriptor } from '../common/descriptor.js';
import { Seed, ExtendedSeed } from '../common/seed.js';
import { newMLDSA87Descriptor } from './descriptor.js';
import { keygen, sign, signDeterministic, verify } from './crypto.js';

/**
 * Property names that carry secret material. Kept non-enumerable so that
 * `Object.keys`, `JSON.stringify`, `{...wallet}`, and default `util.inspect`
 * do not surface them — defense-in-depth against accidental leakage through
 * logs, crash reporters, serializers, etc. Direct access (e.g. `w.sk`)
 * still works for legitimate callers; see `toJSON()` for the redacted
 * public shape.
 */
const SECRET_FIELDS = ['seed', 'sk', 'extendedSeed', '_zeroized'];

/**
 * Failure reasons returned by {@link Wallet.verifyWithReason}. See that
 * method's JSDoc for the meaning of each value.
 *
 * @typedef {'invalid-descriptor'
 *   | 'invalid-signature-type'
 *   | 'invalid-signature-length'
 *   | 'invalid-message-type'
 *   | 'invalid-pk-type'
 *   | 'invalid-pk-length'
 *   | 'weak-public-key'
 *   | 'verification-failed'} VerifyFailureReason
 */

class Wallet {
  /**
   * @param {{descriptor: Descriptor, seed: Seed, pk: Uint8Array, sk: Uint8Array}} opts
   *
   * Ownership contract:
   *
   * - `descriptor` and `seed` are taken **by ownership**. Callers must not
   *   retain, mutate, or zeroize them after construction — `zeroize()`
   *   assumes the wallet is their sole owner. The static factories uphold
   *   this internally; `newWalletFromSeed` defensively copies the caller's
   *   Seed so external code never shares secret-bearing state with a Wallet.
   * - `pk` and `sk` are **defensively copied** into plain `Uint8Array`
   *   instances. Any `Uint8Array` subclass is accepted (notably Node's
   *   `Buffer`), but no subclass is ever retained: `Buffer.prototype.slice`
   *   returns a *shared view* rather than a copy, so storing a caller's
   *   Buffer would make `getPK()`/`getSK()` alias live key state — letting
   *   a holder of a supposedly-public pk copy rewrite the wallet's identity,
   *   and turning the documented `sk.fill(0)` hygiene step into destruction
   *   of the wallet's own secret key.
   *   Because the wallet holds its own copy, `zeroize()` cannot reach the
   *   caller's `pk`/`sk` buffers; callers stay responsible for zeroizing
   *   those themselves (the same division of duty as `newWalletFromSeed`).
   */
  constructor({ descriptor, seed, pk, sk }) {
    if (!(descriptor instanceof Descriptor)) {
      throw new Error('descriptor must be a Descriptor instance');
    }
    if (!(seed instanceof Seed)) {
      throw new Error('seed must be a Seed instance');
    }
    if (!(pk instanceof Uint8Array)) {
      throw new Error('pk must be a Uint8Array');
    }
    if (pk.length !== CryptoPublicKeyBytes) {
      throw new Error(`pk must be ${CryptoPublicKeyBytes} bytes, got ${pk.length}`);
    }
    // Snapshot before validating, and keep the snapshot: the check and the
    // key the wallet holds must see the same bytes, which a caller's buffer
    // (or a SharedArrayBuffer view another thread can write) does not
    // guarantee. The copy is also the normalisation to a plain Uint8Array
    // the ownership contract above requires.
    const pkBytes = Uint8Array.from(pk);
    // Under a weak public key (too few large t1 coefficients) the verifier
    // accepts a signature anyone can compute from the key alone, so no
    // wallet may be built under one. Type and length were checked above,
    // so the only verdict reachable here is 'weak-public-key'. See
    // SECURITY.md "Public Key Validation".
    const pkCheck = validatePublicKey(pkBytes);
    if (pkCheck.ok === false) {
      throw new Error(`pk is a weak ML-DSA-87 public key (${pkCheck.reason})`);
    }
    if (!(sk instanceof Uint8Array)) {
      throw new Error('sk must be a Uint8Array');
    }
    if (sk.length !== CryptoSecretKeyBytes) {
      throw new Error(`sk must be ${CryptoSecretKeyBytes} bytes, got ${sk.length}`);
    }
    const skBytes = Uint8Array.from(sk);
    // Type and length were checked above, so the only verdict reachable
    // here is 'invalid-sk-encoding': an s1 or s2 field of 5, 6 or 7, which
    // key generation never writes and which @theqrl/mldsa87 refuses to sign
    // with. Reject it at construction rather than at the first sign().
    const skCheck = validateSecretKey(skBytes);
    if (skCheck.ok === false) {
      skBytes.fill(0);
      throw new Error(`sk is not a valid ML-DSA-87 secret key (${skCheck.reason})`);
    }
    this.descriptor = descriptor;
    this.seed = seed;
    this.pk = pkBytes;
    this.sk = skBytes;
    this.extendedSeed = ExtendedSeed.newExtendedSeed(descriptor, seed);
    /** @private */
    this._zeroized = false;
    for (const name of SECRET_FIELDS) {
      Object.defineProperty(this, name, { enumerable: false });
    }
  }

  /**
   * Create a new random wallet (non-deterministic).
   * @param {[number, number]} [metadata=[0,0]]
   * @returns {Wallet}
   */
  static newWallet(metadata = [0, 0]) {
    const descriptor = newMLDSA87Descriptor(metadata);
    const seedBytes = randomBytes(48);
    let sk;
    try {
      const seed = new Seed(seedBytes);
      const keypair = keygen(seed, descriptor);
      sk = keypair.sk;
      return new Wallet({ descriptor, seed, pk: keypair.pk, sk });
    } finally {
      seedBytes.fill(0);
      if (sk) sk.fill(0);
    }
  }

  /**
   * Create a wallet deterministically from an existing seed.
   *
   * The caller's `Seed` instance is **defensively copied**: the wallet and
   * the caller's object have independent lifecycles. Zeroizing the input
   * Seed afterwards does not affect the wallet, and `wallet.zeroize()`
   * does not reach the caller's instance — the caller stays responsible
   * for zeroizing their own copy.
   *
   * @param {Seed} seed
   * @param {[number, number]} [metadata=[0,0]]
   * @returns {Wallet}
   */
  static newWalletFromSeed(seed, metadata = [0, 0]) {
    const descriptor = newMLDSA87Descriptor(metadata);
    let sk;
    let seedBytes;
    try {
      const keypair = keygen(seed, descriptor);
      sk = keypair.sk;
      // Copy the caller's Seed so no secret-bearing state is shared across
      // the API boundary; zeroize the transient byte buffer once wrapped.
      seedBytes = seed.toBytes();
      return new Wallet({ descriptor, seed: new Seed(seedBytes), pk: keypair.pk, sk });
    } finally {
      if (seedBytes) seedBytes.fill(0);
      if (sk) sk.fill(0);
    }
  }

  /**
   * @param {ExtendedSeed} extendedSeed
   * @returns {Wallet}
   */
  static newWalletFromExtendedSeed(extendedSeed) {
    const descriptor = extendedSeed.getDescriptor();
    const seed = extendedSeed.getSeed();
    let sk;
    try {
      const keypair = keygen(seed, descriptor);
      sk = keypair.sk;
      return new Wallet({ descriptor, seed, pk: keypair.pk, sk });
    } finally {
      if (sk) sk.fill(0);
    }
  }

  /**
   * @param {string} mnemonic
   * @returns {Wallet}
   */
  static newWalletFromMnemonic(mnemonic) {
    const bin = mnemonicToBin(mnemonic);
    try {
      const extendedSeed = new ExtendedSeed(bin);
      return this.newWalletFromExtendedSeed(extendedSeed);
    } finally {
      bin.fill(0);
    }
  }

  /** @returns {Uint8Array} */
  getAddress() {
    return getAddressFromPKAndDescriptor(this.pk, this.descriptor);
  }

  /**
   * @returns {string} Address with `Q` prefix and lowercase hex body. Pass
   *   through `toChecksumAddress` to obtain the EIP-55-style mixed-case
   *   checksummed form.
   */
  getAddressStr() {
    return addressToString(this.getAddress());
  }

  /** @returns {Descriptor} */
  getDescriptor() {
    return new Descriptor(this.descriptor.toBytes());
  }

  /**
   * @private
   * @throws {Error} If the wallet has been zeroized.
   */
  _requireLive() {
    if (this._zeroized) {
      throw new Error('Wallet has been zeroized');
    }
  }

  /** @returns {ExtendedSeed} */
  getExtendedSeed() {
    this._requireLive();
    return ExtendedSeed.from(this.extendedSeed.toBytes());
  }

  /** @returns {Seed} */
  getSeed() {
    this._requireLive();
    return new Seed(this.seed.toBytes());
  }

  /** @returns {string} hex(ExtendedSeed) */
  getHexExtendedSeed() {
    this._requireLive();
    return `0x${bytesToHex(this.getExtendedSeed().toBytes())}`;
  }

  /** @returns {string} */
  getMnemonic() {
    this._requireLive();
    return binToMnemonic(this.getExtendedSeed().toBytes());
  }

  /**
   * Returns an independent copy of the public key.
   *
   * Always a plain `Uint8Array`, never a `Uint8Array` subclass, regardless
   * of what the wallet was constructed with. Mutating the result can never
   * reach the wallet's internal key or the address derived from it.
   *
   * @returns {Uint8Array}
   */
  getPK() {
    return Uint8Array.from(this.pk);
  }

  /**
   * Returns a copy of the secret key.
   *
   * Always a plain `Uint8Array`, never a `Uint8Array` subclass, so the
   * returned buffer is genuinely independent of the wallet's internal state.
   *
   * @returns {Uint8Array}
   * @warning Caller is responsible for zeroing the returned buffer when done
   * (e.g. `sk.fill(0)`). The Wallet's `zeroize()` method cannot reach copies
   * returned by this method.
   */
  getSK() {
    this._requireLive();
    return Uint8Array.from(this.sk);
  }

  /**
   * Sign a message. The wallet binds the signature to its descriptor via
   * the domain-separated signing context; callers do not need to pass it
   * explicitly.
   *
   * Signing is **hedged** by default (FIPS 204 §3.4, recommended per
   * TOB-QRLLIB-6) — two signs over the same `(wallet, message)` pair
   * produce distinct signature bytes that both verify under the same
   * public key. For protocols that require deterministic signatures
   * (RANDAO-style verifiable beacon contributions, KAT / ACVP vector
   * reproduction), use {@link Wallet#signDeterministic} instead.
   *
   * @param {Uint8Array} message
   * @returns {Uint8Array} Signature bytes.
   */
  sign(message) {
    this._requireLive();
    return sign(this.sk, message, signingContext(this.descriptor));
  }

  /**
   * Sign a message deterministically (FIPS 204 §3.5). The same
   * `(wallet, message)` pair always yields byte-identical signatures.
   * Use only when determinism is itself a protocol requirement (see
   * {@link Wallet#sign} for the recommended hedged default and the
   * TOB-QRLLIB-6 rationale).
   *
   * @param {Uint8Array} message
   * @returns {Uint8Array} Signature bytes.
   */
  signDeterministic(message) {
    this._requireLive();
    return signDeterministic(this.sk, message, signingContext(this.descriptor));
  }

  /**
   * Verify a signature. The descriptor is required so verification uses
   * the same domain-separated context that signing did.
   *
   * **Total over malformed inputs**: wrong-typed or wrong-length
   * signature/message/pk and a non-Descriptor descriptor all return
   * `false` — this boundary never throws. A weak public key
   * (see {@link Wallet.verifyWithReason}) also returns
   * `false`, whatever the signature. Use
   * {@link Wallet.verifyWithReason} when you need to distinguish *why*
   * verification failed.
   *
   * @param {Uint8Array} signature
   * @param {Uint8Array} message
   * @param {Uint8Array} pk
   * @param {Descriptor} descriptor
   * @returns {boolean}
   */
  static verify(signature, message, pk, descriptor) {
    return Wallet.verifyWithReason(signature, message, pk, descriptor).ok;
  }

  /**
   * Verify a signature with a discriminated failure reason (TOB-QRLLIB-14
   * — port from the `go-qrllib` Trail of Bits engagement). Returns
   * `{ ok: true }` on success, or `{ ok: false, reason }` with a typed
   * reason on failure. This is a non-destructive companion to
   * {@link Wallet.verify} — the boolean form is unchanged.
   *
   * Failure-reason taxonomy:
   *  - `'invalid-descriptor'` — `descriptor` is not a `Descriptor` instance
   *  - `'invalid-signature-type'` — `signature` is not a `Uint8Array`
   *  - `'invalid-signature-length'` — `signature` is the wrong byte length
   *  - `'invalid-message-type'` — `message` is not a `Uint8Array`
   *  - `'invalid-pk-type'` — `pk` is not a `Uint8Array`
   *  - `'invalid-pk-length'` — `pk` is the wrong byte length
   *  - `'weak-public-key'` — `pk` is well-formed but has too few large t1
   *    coefficients, so the verifier would accept a signature anyone can
   *    compute from the key alone; rejected before the primitive runs
   *    (see below)
   *  - `'verification-failed'` — well-formed inputs, signature does not verify
   *
   * The boolean {@link Wallet.verify} collapses all of these into `false`
   * to preserve constant-time semantics at the verification boundary;
   * `verifyWithReason` exposes them only for diagnostic / error-reporting
   * use cases (e.g. wallet UI telling the user the descriptor is wrong vs.
   * the signature is forged). Do not branch program logic on the reason
   * in security-sensitive paths.
   *
   * The weak-key check is not part of FIPS 204. A key is weak unless at
   * least 76 of its 2048 t1 coefficients lie in [96, 415] or [608, 927];
   * under a weak key the verifier accepts a signature anyone can compute
   * from the key alone, and the standard requires it to (Wycheproof tcId
   * 66, 174 and 240), so `@theqrl/mldsa87` accepts it and this method
   * rejects it first. go-qrllib, rust-qrllib and qrypto.js apply the same
   * rule and share its test vectors. Key generation never produces a weak
   * key. SECURITY.md "Public Key Validation" has the derivation.
   *
   * @param {Uint8Array} signature
   * @param {Uint8Array} message
   * @param {Uint8Array} pk
   * @param {Descriptor} descriptor
   * @returns {{ok: true} | {ok: false, reason: VerifyFailureReason}}
   */
  static verifyWithReason(signature, message, pk, descriptor) {
    if (!(descriptor instanceof Descriptor)) {
      return { ok: false, reason: 'invalid-descriptor' };
    }
    if (!(signature instanceof Uint8Array)) {
      return { ok: false, reason: 'invalid-signature-type' };
    }
    if (!(message instanceof Uint8Array)) {
      return { ok: false, reason: 'invalid-message-type' };
    }
    if (!(pk instanceof Uint8Array)) {
      return { ok: false, reason: 'invalid-pk-type' };
    }
    // Snapshot so the weak-key check and the verifier see the same bytes;
    // a caller's buffer can change between the two (a SharedArrayBuffer
    // view written by another thread), and the check must gate exactly the
    // key that is verified against.
    const pkBytes = Uint8Array.from(pk);
    // The primitive accepts signatures under a weak key, so the rejection
    // happens here, before it runs. Only the weak-key verdict is used:
    // validatePublicKey also reports a wrong length, but that is left to
    // the lower layer so the existing order of 'invalid-signature-length'
    // and 'invalid-pk-length' is unchanged.
    const pkCheck = validatePublicKey(pkBytes);
    if (pkCheck.ok === false && pkCheck.reason === 'weak-public-key') {
      return { ok: false, reason: 'weak-public-key' };
    }
    // Length checks delegate to the lower layer, whose validation errors
    // carry stable machine-readable `code`s (see crypto.js `typedError`);
    // we classify by code, never by message text. The final `throw e` in
    // the catch block below is a defensive safety net — given the type
    // pre-checks above, the only lower-layer failures reachable here are
    // the two length codes. If a future lower-layer change introduces an
    // unclassified error, we want the surprise to propagate rather than
    // be silently collapsed into 'verification-failed'. The re-raise is
    // therefore unreachable from any current public-API call site;
    // covered by inspection rather than by a test that would have to
    // monkey-patch the lower layer.
    try {
      const ok = verify(signature, message, pkBytes, signingContext(descriptor));
      return ok ? { ok: true } : { ok: false, reason: 'verification-failed' };
    } catch (e) {
      const { code } = /** @type {Error & {code?: string}} */ (e);
      if (code === 'ERR_SIGNATURE_LENGTH') {
        return { ok: false, reason: 'invalid-signature-length' };
      }
      if (code === 'ERR_PK_LENGTH') {
        return { ok: false, reason: 'invalid-pk-length' };
      }
      /* c8 ignore next 2 */
      throw e;
    }
  }

  /**
   * Redacted JSON shape used by `JSON.stringify`. Returns only public
   * information — address and public key. Secret material (sk, seed,
   * extendedSeed) is intentionally excluded so that accidental
   * serialization through logs, crash reporters, telemetry, structured
   * clone, or object spreading cannot leak secrets.
   *
   * Callers who need the raw material must ask for it explicitly via
   * `getSK()`, `getSeed()`, `getExtendedSeed()`, or `getMnemonic()`.
   *
   * @returns {{address: string, pk: string}}
   */
  toJSON() {
    return {
      address: this.getAddressStr(),
      pk: `0x${bytesToHex(this.pk)}`,
    };
  }

  /**
   * Safe representation for Node's `util.inspect` / `console.log`.
   * Never includes secret material.
   * @returns {string}
   */
  [Symbol.for('nodejs.util.inspect.custom')]() {
    const state = this._zeroized ? 'zeroized' : 'live';
    const addr = this._zeroized ? '<zeroized>' : this.getAddressStr();
    return `Wallet { address: '${addr}', state: '${state}', <secret material redacted> }`;
  }

  /**
   * Securely zeroize sensitive key material.
   * Call this when the wallet is no longer needed to minimize
   * the window where secrets exist in memory.
   *
   * Note: JavaScript garbage collection may retain copies;
   * this provides best-effort zeroization.
   */
  zeroize() {
    if (this.sk) {
      this.sk.fill(0);
      this.sk = null;
    }
    if (this.seed) {
      this.seed.zeroize();
      this.seed = null;
    }
    if (this.extendedSeed) {
      this.extendedSeed.zeroize();
      this.extendedSeed = null;
    }
    this._zeroized = true;
  }
}

export { Wallet };
