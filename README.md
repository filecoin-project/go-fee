# go-fee

Go implementation of the **FEE (Filecoin Encryption Envelope)** — the
standard encryption container specified in
[FRC-0120](https://github.com/filecoin-project/FIPs/blob/master/FRCs/frc-0120.md).

FEE decouples encryption metadata from ciphertext so that encrypted data stored
on Filecoin is portable across applications and key-management systems. A FEE
blob is a [COSE](https://www.rfc-editor.org/rfc/rfc9052) (CBOR) envelope —
algorithm identifiers, base nonce, recipient descriptors — immediately followed
by the detached ciphertext:

```
blob = envelope ‖ ciphertext
```

The body cipher is **chunked AES-256-GCM (STREAM)**: the plaintext is split
into fixed-size chunks (256 KiB by default), each sealed independently under a
derived nonce. That gives streaming encryption and decryption with
O(chunk size) memory, plus random-access decryption of any byte range at
O(chunk size) cost. The content-encryption key (CEK) can be wrapped to any
number of recipients — **ECDH-ES+A256KW** to an X25519 public key,
**HPKE** to a hybrid post-quantum MLKEM1024-P384 public key, **A256KW** under a
pre-shared symmetric key, or managed entirely out of band — without
re-encrypting the data.

The wire format follows FRC-0120. This repo is pinned to FilOz's TypeScript
implementation, `filecoin-encryption-envelope` in
[`synapse-sdk`](https://github.com/FilOzone/synapse-sdk), by
[cross-implementation test vectors](./vectors/README.md).

## Install

```sh
go get github.com/filecoin-project/go-fee
```

Requires Go 1.26+ (for `crypto/hpke`). The package name is `fee` (the module path ends in
`go-fee`), so an explicit import name keeps things readable:

```go
import (
    fee "github.com/filecoin-project/go-fee"
)
```

## Packages

| Package | Purpose |
|---|---|
| [`fee`](.) (root) | Composes the primitives below into a small API: whole-object `Encrypt`/`Decrypt`, byte-range `DecryptRange`, and the cacheable envelope parameters (`BodyDescriptor`) that let a range read skip the header. Adds no cryptography of its own. |
| [`aesstream`](./aesstream) | The chunked AES-256-GCM STREAM body cipher: push-mode `Writer`, pull-mode `EncryptReader`, the decrypting `Reader`, plus the range primitives (`CiphertextRange`, `SpanReader`, `OpenSpan`) that `fee.DecryptRange` is built on. |
| [`cose`](./cose) | Just enough of COSE (RFC 9052): `COSE_Encrypt` (tag 96) / `COSE_Encrypt0` (tag 16) with a detached payload, and the `Enc_structure` AAD. |
| [`ecdhkw`](./ecdhkw) | ECDH-ES+A256KW key wrap over X25519 (COSE algorithm −31). |
| [`aeskw`](./aeskw) | RFC 3394 AES Key Wrap / A256KW (COSE algorithm −5). |
| [`hpkekw`](./hpkekw) | HPKE key encryption (COSE-HPKE Key Encryption mode) with MLKEM1024-P384, SHAKE256 and AES-256-GCM, the HPKE-10-KE suite (private-use COSE algorithm −65794 until IANA assigns one). |
| [`vectors`](./vectors) | Cross-implementation test vectors pinning the wire format against the TypeScript reference. |

Most applications only need the root `fee` package.

## Usage

### Encrypt and decrypt to an X25519 recipient

`fee.Encrypt` generates a fresh CEK, wraps it to each recipient, and returns a
streaming reader over `envelope ‖ ciphertext`. Plaintext is pulled through the
cipher as the reader is read; `Close` it when done so its chunk buffers go back
to the pool for the next stream.

```go
package main

import (
    "bytes"
    "crypto/ecdh"
    "crypto/rand"
    "fmt"
    "io"
    "log"

    fee "github.com/filecoin-project/go-fee"
)

func main() {
    // The recipient's X25519 keypair. Normally only the public key is known
    // to the encryptor.
    priv, err := ecdh.X25519().GenerateKey(rand.Reader)
    if err != nil {
        log.Fatal(err)
    }

    // A kid names the recipient's key. It is opaque bytes to the library —
    // e.g. a DID verification method ID.
    kid := []byte("did:key:z6MkExample#key-1")

    // Encrypt. The returned reader streams envelope‖ciphertext.
    r, _, err := fee.Encrypt(
        bytes.NewReader([]byte("hello, filecoin")),
        []fee.Recipient{fee.NewECDHESRecipient(kid, priv.PublicKey())},
    )
    if err != nil {
        log.Fatal(err)
    }
    defer r.Close()

    blob, err := io.ReadAll(r)
    if err != nil {
        log.Fatal(err)
    }

    // Decrypt with the matching private key.
    pr, err := fee.Decrypt(bytes.NewReader(blob), fee.NewECDHESUnwrapper(kid, priv))
    if err != nil {
        log.Fatal(err)
    }
    plaintext, err := io.ReadAll(pr)
    if err != nil {
        log.Fatal(err) // a non-EOF read error means: discard the plaintext
    }

    fmt.Printf("%s\n", plaintext)
}
```

### Multiple recipients, mixed algorithms

The same CEK is wrapped to every recipient, so any one of them can recover the
object. Wrap algorithms may be mixed in one envelope; on decrypt a recipient is
found by its kid and the algorithm comes from its COSE header — the caller
never chooses it.

```go
func encryptShared(data []byte, alicePub *ecdh.PublicKey, kek []byte) ([]byte, error) {
    r, _, err := fee.Encrypt(bytes.NewReader(data), []fee.Recipient{
        // ECDH-ES+A256KW to Alice's X25519 public key.
        fee.NewECDHESRecipient([]byte("did:key:alice#key-1"), alicePub),
        // A256KW under a pre-shared 32-byte key-encryption key.
        fee.NewA256KWRecipient([]byte("did:example:custody#kek-1"), kek),
    })
    if err != nil {
        return nil, err
    }
    defer r.Close()
    return io.ReadAll(r)
}

func decryptWithKEK(blob, kek []byte) ([]byte, error) {
    r, err := fee.Decrypt(bytes.NewReader(blob),
        fee.NewA256KWUnwrapper([]byte("did:example:custody#kek-1"), kek))
    if err != nil {
        return nil, err
    }
    return io.ReadAll(r)
}
```

### A post-quantum recipient

`NewHPKERecipient` wraps the CEK with HPKE (RFC 9180) to an MLKEM1024-P384
public key: ML-KEM-1024 combined with ECDH over P-384, so the wrap holds while
either one does. It adds about 1.7 KB to the envelope. Every recipient wraps
the same CEK, so an envelope is only as strong as its weakest recipient: to
protect an object from a future quantum attacker, give it no X25519 recipient.

```go
func encryptPQ(data, pubBytes, kid []byte) (io.ReadCloser, error) {
    // pubBytes is the 1665-byte HPKE public key: the ML-KEM-1024
    // encapsulation key followed by the uncompressed P-384 point.
    pub, err := hpke.MLKEM1024P384().NewPublicKey(pubBytes)
    if err != nil {
        return nil, err
    }
    r, _, err := fee.Encrypt(bytes.NewReader(data), []fee.Recipient{fee.NewHPKERecipient(kid, pub)})
    return r, err
}

func decryptPQ(blob, kid, mlkemSeed, p384Scalar []byte) (io.Reader, error) {
    dk, err := mlkem.NewDecapsulationKey1024(mlkemSeed)
    if err != nil {
        return nil, err
    }
    ec, err := ecdh.P384().NewPrivateKey(p384Scalar)
    if err != nil {
        return nil, err
    }
    priv, err := hpke.NewHybridPrivateKey(dk, ec)
    if err != nil {
        return nil, err
    }
    return fee.Decrypt(bytes.NewReader(blob), fee.NewHPKEUnwrapper(kid, priv))
}
```

### Recipients without a kid

A kid is optional. Pass `nil` and the recipient is written without one; a
decryptor then finds it by trying its keys, since a wrong key fails the
key-wrap integrity check (or, for HPKE, the AEAD open). An unwrapper built with a `nil` kid is likewise tried
against every recipient of its algorithm. To try several keys in one decrypt,
combine them with `MultiUnwrapper`:

```go
func decryptWithAnyKEK(blob []byte, keks [][]byte) ([]byte, error) {
    var keys []fee.RecipientUnwrapper
    for _, kek := range keks {
        keys = append(keys, fee.NewA256KWUnwrapper(nil, kek))
    }
    r, err := fee.Decrypt(bytes.NewReader(blob), fee.MultiUnwrapper(keys...))
    if err != nil {
        return nil, err
    }
    return io.ReadAll(r)
}
```

A recipient with a kid is tried first with the keys that share it, then with
the keys that have none, and never with a key whose kid differs. A recipient
without a kid is tried with every key, in order. One decrypt attempts at most
`MaxUnwrapAttempts` (64) unwraps, so pass a kid wherever a decryptor may hold
more than one key.

### Streaming

Both directions stream with O(chunk size) memory: `Encrypt` produces the blob
as the plaintext is read, and `Decrypt` reads only the small envelope header up
front, decrypting the ciphertext on demand. Neither buffers the whole object.

Both directions are pull-based. The reader `Encrypt` returns fills one chunk
from the plaintext per read, seals it, and serves the sealed bytes; no
goroutine or pipe sits between the source and the consumer. It also implements
`io.WriterTo`, so `io.Copy` from it hands each sealed chunk to the destination
in a single write (256 KiB + tag at the default chunk size) rather than in
32 KiB pieces. A `Close` returns the reader's two chunk buffers to a pool that
the next stream draws from; the readers `Decrypt` and `DecryptRange` return can
be closed the same way.

```go
func encryptFile(src, dst string, recipients []fee.Recipient) error {
    in, err := os.Open(src)
    if err != nil {
        return err
    }
    defer in.Close()

    info, err := in.Stat()
    if err != nil {
        return err
    }

    // WithPlaintextLength is optional: it records the plaintext length in the
    // envelope, so readers detect a truncated blob from its size, and fails
    // the stream if the plaintext turns out to be a different length.
    r, _, err := fee.Encrypt(in, recipients, fee.WithPlaintextLength(info.Size()))
    if err != nil {
        return err
    }
    defer r.Close()

    out, err := os.Create(dst)
    if err != nil {
        return err
    }
    defer out.Close()

    _, err = io.Copy(out, r)
    return err
}

func decryptFile(src, dst string, u fee.RecipientUnwrapper) error {
    in, err := os.Open(src)
    if err != nil {
        return err
    }
    defer in.Close()

    r, err := fee.Decrypt(in, u)
    if err != nil {
        return err
    }

    out, err := os.Create(dst)
    if err != nil {
        return err
    }
    defer out.Close()

    // Decryption is streaming: each chunk is released as soon as it
    // authenticates. A non-EOF error from the copy means the bytes written so
    // far are incomplete — discard dst.
    _, err = io.Copy(out, r)
    return err
}
```

### Pull-mode body cipher

The `aesstream` package exposes the body cipher on its own, without the COSE
envelope, for callers that carry the key material and parameters some other
way. It encrypts in either direction of data flow: `Writer` is pushed
plaintext and writes ciphertext to a destination, and `EncryptReader` pulls
plaintext from a source as its consumer reads ciphertext. Both produce
identical bytes for the same `Config`; `Reader` decrypts what either wrote.

`EncryptReader` suits a pipeline that is already shaped as readers, such as a
request body streamed into a store that hashes and writes whatever it is
handed. Each chunk is filled straight from the source with one `io.ReadFull`,
so a source that delivers small reads still yields full chunks, and `WriteTo`
passes each sealed chunk to the destination whole.

```go
import (
    "io"

    "github.com/filecoin-project/go-fee/aesstream"
)

// sealStream encrypts plaintext into dst and returns the ciphertext length.
// cfg carries the CEK, the 7-byte base nonce and the AAD the decryptor will
// be given; the caller records them beside the ciphertext.
func sealStream(dst io.Writer, plaintext io.Reader, cfg aesstream.Config) (int64, error) {
    r, err := aesstream.NewEncryptReader(plaintext, cfg)
    if err != nil {
        return 0, err
    }
    // Close returns the chunk buffers to the pool; a stream that is never
    // closed is collected normally, it just allocates its own next time.
    defer r.Close()

    // io.Copy uses WriteTo: one write per sealed chunk. A source read error
    // surfaces here and ends the stream before its final chunk, so the bytes
    // written so far are a truncated ciphertext that will fail to decrypt.
    return io.Copy(dst, r)
}

func newConfig(cek []byte, aad []byte) (aesstream.Config, error) {
    baseNonce, err := aesstream.NewBaseNonce()
    if err != nil {
        return aesstream.Config{}, err
    }
    return aesstream.Config{Key: cek, BaseNonce: baseNonce, AAD: aad}, nil
}

func openStream(dst io.Writer, ciphertext io.Reader, cfg aesstream.Config) error {
    r, err := aesstream.NewReader(ciphertext, cfg)
    if err != nil {
        return err
    }
    defer r.Close()
    _, err = io.Copy(dst, r)
    return err
}
```

`cfg.Key` is a 32-byte AES-256 CEK, fresh from `crypto/rand` for every stream
(the CEK-reuse warning above applies here too). The same applies inside the `fee` package: `Encrypt` and `EncryptWithCEK`
are built on `EncryptReader`, which is why their readers implement
`io.WriterTo` and why closing them matters.

### External CEK (recipient-less envelopes)

When the CEK is managed out of band — derived from a master key, or issued and
unwrapped by a custody service — use `EncryptWithCEK` / `DecryptWithCEK`. With
no recipients, the envelope is a recipient-less `COSE_Encrypt0` (tag 16).

```go
func roundTripExternalCEK(data []byte) ([]byte, error) {
    cek := make([]byte, 32) // AES-256
    if _, err := rand.Read(cek); err != nil {
        return nil, err
    }

    r, _, err := fee.EncryptWithCEK(bytes.NewReader(data), cek, nil)
    if err != nil {
        return nil, err
    }
    defer r.Close()
    blob, err := io.ReadAll(r)
    if err != nil {
        return nil, err
    }

    pr, err := fee.DecryptWithCEK(bytes.NewReader(blob), cek)
    if err != nil {
        return nil, err
    }
    return io.ReadAll(pr)
}
```

> **Warning:** never use a CEK for more than one encryption. FRC-0120 forbids
> it, and a retry of the same plaintext or an aborted attempt counts as another
> encryption. The only cross-envelope nonce separation is the random 7-byte
> base nonce, which collides at a ~2²⁸-envelope birthday bound, and an AES-GCM
> (key, nonce) reuse is catastrophic. `fee.Encrypt` draws a fresh CEK every
> call; with `EncryptWithCEK` this is the caller's obligation. A derived CEK
> needs an input that changes for every encryption, such as a random salt: one
> derived from the object's identifier alone repeats when the object is
> encrypted again.

A CEK must be 32 bytes and not all zeros. Every entry point that takes one
rejects any other key with `fee.ErrInvalidCEK`, and so does decryption when a
recipient unwraps to one.

### Range (seekable) decryption

Because chunks are sealed independently, any plaintext byte range can be
decrypted without fetching or decrypting the rest of the object.
`fee.DecryptRange` takes the stored blob as an `io.ReaderAt` plus its exact
size and the inclusive plaintext range `[start, end]` — HTTP `Range` semantics,
where an `end` past the last byte clamps and an unsatisfiable range is
`aesstream.ErrRange` — unwraps the CEK just as `fee.Decrypt` does, and returns
a reader over exactly the requested bytes:

```go
import (
    "fmt"
    "io"
    "net/http"
    "os"
    "strconv"

    fee "github.com/filecoin-project/go-fee"
)

// serveRange answers an HTTP range request straight from an encrypted object.
func serveRange(w http.ResponseWriter, f *os.File, size int64, u fee.RecipientUnwrapper, start, end int64) error {
    r, err := fee.DecryptRange(f, size, u, start, end)
    if err != nil {
        return err // aesstream.ErrRange here means a 416
    }

    // Len is the range length after end clamps to the object; Size is the whole
    // object's plaintext size. Both are known before any ciphertext is read.
    w.Header().Set("Content-Length", strconv.FormatInt(r.Len(), 10))
    w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, start+r.Len()-1, r.Size()))
    w.WriteHeader(http.StatusPartialContent)

    _, err = io.Copy(w, r) // decrypts chunk by chunk, O(chunk size) memory
    return err
}
```

Only the envelope header and the ciphertext chunks the range overlaps are read:
one small `ReadAt` at offset 0 for the header, then one `ReadAt` per overlapping
chunk as the result is read. Every chunk read is authenticated, so a tampered
chunk fails rather than yielding corrupt plaintext.

Nothing beyond the header is fetched until the first `Read`, so a caller backed
by a remote store can prefetch the whole span in a single range request:

```go
r, err := fee.DecryptRange(blob, size, unwrapper, start, end)
// ...
spanStart, spanEnd := r.CiphertextSpan() // blob-absolute, inclusive; one range request
```

The span is chunk-aligned, so it over-fetches by at most the unused head of the
first chunk and tail of the last (under 2 × chunk size total).

`fee.PlaintextSize` reports an object's decrypted size from the envelope header
alone — no key material, no ciphertext — which is what a `HEAD` response or a
suffix range (`bytes=-N`) needs. `fee.DecryptRangeWithCEK` is the external-CEK
counterpart of `DecryptRange`. Callers holding raw ciphertext spans rather than a
whole blob can use `aesstream.CiphertextRange` / `SpanReader` / `OpenSpan`
directly.

### Caching the envelope parameters

The envelope is a fixed prefix of every stored object, so a store that keeps its
own metadata beside the blob can record what a range decrypt needs from it and
skip the header read as well. `fee.Encrypt` reports those two values alongside
the reader: the envelope length and the `Enc_structure` AAD. They are complete
before any plaintext is read, so a writer can store them while the upload is
still streaming:

```go
// d goes alongside the blob's location and size.
r, d, err := fee.Encrypt(plaintext, recipients)
```

`fee.DecryptRangeWithCEK(blob, blobSize, cek, start, end, &d)` then serves a
range with no envelope round trip at all: the only bytes fetched are the
ciphertext chunks the range overlaps. `d.PlaintextSize(blobSize)` answers a
`HEAD` or resolves a suffix range from the stored record alone, reading
nothing.

Both values are non-secret — they are already in the clear at the front of the
blob — and the CEK is deliberately not among them. Store the AAD rather than the
protected header it contains: the `Enc_structure`'s context string differs
between a `COSE_Encrypt` and a recipient-less `COSE_Encrypt0`, so caching the
protected header alone would need a companion flag recording which form was
written. The base nonce, chunk size and any declared plaintext length are read
from the protected header in the AAD (`d.ChunkSize()` and `d.BaseNonce()`
report the first two), so a cached record gets the same checks as the
envelope: a declared plaintext length is checked against `blobSize`
(`ErrSizeMismatch`), even for a range that never reads the final chunk. A stale
or corrupted record cannot serve wrong plaintext, since the AAD is bound into
every chunk's GCM tag and the envelope length decides which bytes are read; it
fails with `aesstream.ErrCorrupted` instead.

## Upgrading from v0.2

**Envelopes written by v0.2 do not decrypt with this version.** The wire format
now follows the Synapse SDK (see [Wire format](#wire-format)): a new `typ`,
every body parameter protected, the chunk size at label `-1`, a plaintext
length in place of the chunk count, and an empty protected header on A256KW
recipients. Decrypt existing objects with v0.2 and re-encrypt them with this
version.

API changes:

- `BodyDescriptor` holds only `HeaderLen` and `AAD`. The base nonce and chunk
  size are read from the protected header in the AAD, through the new
  `ChunkSize()` and `BaseNonce()` methods. A store that persists descriptors
  keeps those two values.
- `Decrypt` and `DecryptRange` find a recipient by trying keys (see
  [Recipients without a kid](#recipients-without-a-kid)), so a `kid` is now
  optional when encrypting and decrypting. New: `MultiUnwrapper`,
  `MaxUnwrapAttempts` and `ErrUnwrapAttemptLimit`.
- `ErrNoMatchingRecipient` now means no recipient could be unwrapped. When a
  key was tried and failed it also wraps `aeskw.ErrIntegrity`, which a wrong
  KEK used to return on its own. `ErrUnsupportedRecipientAlg` is removed: a key
  is only tried against recipients of its own algorithm.
- `WithContentLength` is renamed `WithPlaintextLength`, and
  `ErrContentLengthMismatch` is renamed `ErrPlaintextLengthMismatch`. The option
  records the plaintext length rather than a chunk count, and must be at most
  `MaxPlaintextLength`. `ErrSizeMismatch` now compares the blob size with that
  length, on every range path, cached descriptors included.
- Every decode path limits the envelope to `MaxEnvelopeSize` (1 MiB), and
  `Encrypt` refuses to write a larger one (`cose.ErrTooLarge`).
- A failure to decode an envelope also matches `ErrMalformedEnvelope`. A
  failure to read it from its source wraps the source's error instead.
- An all-zero CEK is rejected (`ErrInvalidCEK`), whether supplied or
  recovered by unwrapping.
- `cose` adds `WithStrictEncoding`, `WithMaxSize` and `ParseEncStructure`.
  `aesstream.MaxChunks` is 2^32 − 1.

## Wire format

`blob = envelope ‖ ciphertext` (COSE detached payload). The envelope is
self-delimiting CBOR; everything after it is the STREAM ciphertext.

```
envelope    = 16([ protected, unprotected, null ])              # no recipients
            | 96([ protected, unprotected, null, recipients ])  # with recipients
protected   = { 1: -65793, 16: "application/vnd.filecoin-encryption+cose",
                5: baseNonce(7B), -1: chunkSize,
                ? -65789: plaintextLength, ? -65792: appMetadata }
unprotected = { }
recipient   = [ h'',          { 1: -5, ? 4: kid }, wrappedKey ]   # A256KW
            | [ { 1: -31 },   { ? 4: kid, -1: ephemeralKey }, wrappedKey ]  # ECDH-ES+A256KW
            | [ { 1: -65794, ? 4: kid }, { -4: enc(1665B) }, wrappedKey(48B) ]  # HPKE
```

- **Body cipher** — chunked AES-256-GCM-STREAM (private-use COSE algorithm
  −65793). Per-chunk nonce is
  `baseNonce[7] ‖ chunkIndex[4, big-endian] ‖ lastFlag[1]` (`0x01` on the final
  chunk), tag 16 bytes. The STREAM construction (Hoang–Reyhanitabar–Rogaway–
  Vizár, as used by [age](https://age-encryption.org) and Google Tink) enforces
  chunk order and detects truncation and insertion.
- **Body AAD** — the COSE `Enc_structure` over the protected header, identical
  for every chunk. Every FEE body parameter is protected, so the algorithm,
  envelope type, base nonce, chunk size, plaintext length and application
  metadata are all authenticated into the ciphertext. The body unprotected
  header is empty, and an envelope that carries any FEE parameter there is
  rejected as `ErrMalformedEnvelope`.
- **Chunking** — a producer writes `max(1, ceil(len / chunkSize))` chunks, with
  the remainder in the final chunk; empty input is one empty chunk. Each
  plaintext length has exactly one encoding: a plaintext of exactly
  `k × chunkSize` bytes ends in a full final chunk, and a stream that ends in an
  empty chunk after full ones is rejected (`aesstream.ErrCiphertextSize`).
- **Chunk size** (label −1) — required. FRC-0120 places it in COSE's
  algorithm-scoped label range (RFC 9052 §3.1).
- **Plaintext length** (label −65789) — emitted only when the length is known
  before encryption, and not required to decrypt. Because each length has one
  encoding, a reader checks it exactly against the blob size and detects any
  truncation, including one inside the final chunk, even when a range never
  reads that chunk (`ErrSizeMismatch`).
- **Application metadata** (label −65792) — a string-keyed map, written only
  when `fee.WithAppMetadata` is given. It is authenticated with the rest of the
  protected header, not interpreted, and not encrypted.
- **A256KW recipients** (alg −5) — the protected header is empty (`h''`) and
  `alg` is unprotected, as RFC 9053 §6.2.1 requires. For A256KW and
  ECDH-ES+A256KW the wrapped CEK is exactly 40 bytes.
- **HPKE recipients** (alg −65794, private use) — COSE-HPKE Key
  Encryption mode (draft-ietf-cose-hpke-27 §3.3), base mode, with KEM
  MLKEM1024-P384 (0x0051), KDF SHAKE256 (0x0011) and AEAD AES-256-GCM. This is
  the HPKE-10-KE suite of draft-ietf-cose-hpke-pq-pqt-01, whose algorithm value
  is still TBD (the draft assumes 59); FEE writes −65794 until IANA assigns
  one. COSE-HPKE (draft-ietf-cose-hpke-27 §3) allows PSK mode with this
  algorithm; FEE allows base mode only. `alg` and `kid` are protected; the
  1665-byte encapsulated key is unprotected at −4; the wrapped CEK is 48 bytes;
  psk_id (−5) must be absent. The labels −4 and −5 are the values
  draft-ietf-cose-hpke-27 assumes, pending IANA assignment. The HPKE info is the
  deterministic CBOR of `["HPKE Recipient", -65793, recipientProtected, h'']`,
  with the recipient's protected bytes as received, and the aad is empty.
- **Envelope processing** — every CBOR item, including the serialized protected
  headers, must use definite lengths and shortest-form arguments, and may
  contain no floats, no tags besides the envelope's own, and no simple values
  other than `false`, `true` and `null` (`cose.WithStrictEncoding`). Duplicate
  labels are rejected, as is any integer outside ±(2^53 − 1), which the Synapse
  SDK cannot represent. `crit` must be protected and may name only parameters
  this package processes that are present in the same protected header, never
  `crit` itself. A Partial IV in either content bucket is rejected, as is any
  label in both the protected and unprotected header, for the body and for
  each recipient. Every recipient is checked when the envelope is read,
  whether or not it is used. Unknown non-critical parameters are ignored. See
  [Security notes](#security-notes) for the parser's size limits.
- **ECDH-ES key derivation** (alg −31) — HKDF-SHA-256 (RFC 5869) over the X25519
  shared secret, as RFC 9053 §6.3.1 requires, with the §5.2 `COSE_KDF_Context`
  as the info parameter: `AlgorithmID` −5 (A256KW), empty PartyU/PartyV,
  `keyDataLength` 256, and the recipient's serialized protected header
  `h'a101381e'`. JOSE derives ECDH-ES differently (RFC 7518 §4.6 uses the NIST
  SP 800-56A single-step KDF); a KEK derived that way will not unwrap. v0.1.0
  used the COSE Concat-KDF here, so envelopes it encrypted to X25519 recipients
  need decrypting with v0.1.0 and re-encrypting with this version; see the
  [`ecdhkw` package documentation](https://pkg.go.dev/github.com/filecoin-project/go-fee/ecdhkw)
  for the API change that comes with it.

## Security notes

- **Streaming decryption releases plaintext before the stream ends.** Each
  chunk is emitted as soon as it authenticates, so a truncated or tampered
  stream can yield valid leading plaintext followed by an error. Treat any
  non-EOF error from a plaintext reader as "discard everything"; only a clean
  `io.EOF` means the object was intact and complete.
- **CEK uniqueness.** `Encrypt` generates a fresh CEK per envelope. With
  `EncryptWithCEK` the caller must supply a new CEK for every encryption (see
  above).
- **Recipient matching.** A key is tried only against recipients of its own
  algorithm whose kid, in either header bucket, byte-for-byte equals its own,
  or where the key or the recipient has no kid. A wrong key fails the AES key
  wrap integrity check or, for HPKE, the AEAD open, so trying one is safe, and one decrypt tries at most
  `MaxUnwrapAttempts` keys. The recipient array is not authenticated by the
  body, so anyone can add recipients; this bounds the work they can cause.
- **Parser limits.** The envelope is parsed before anything is authenticated,
  so every decrypt path limits it: at most `MaxEnvelopeSize` (1 MiB, as in the
  Synapse SDK) is read looking for its end, nesting is limited to 256 levels,
  and an array or map may hold at most 131,072 entries. A larger envelope fails
  with `cose.ErrTooLarge`, and `Encrypt` refuses to write one.
- **Envelope type pinning.** Encrypt writes, and Decrypt requires, the COSE
  `typ` `application/vnd.filecoin-encryption+cose`, so non-FEE blobs are rejected
  before any key material is touched.

## Specifications and related work

- [FRC-0120 — Filecoin Encryption Envelope](https://github.com/filecoin-project/FIPs/blob/master/FRCs/frc-0120.md), and the
  [discussion](https://github.com/filecoin-project/FIPs/discussions/1253) it
  came out of
- [`filecoin-encryption-envelope`](https://github.com/FilOzone/synapse-sdk/tree/master/packages/filecoin-encryption-envelope)
  — TypeScript implementation; see
  [`vectors/`](./vectors/README.md) for the cross-implementation fixtures
- [`foc-encryption`](https://github.com/Kubuxu/foc-encryption-demo) — the
  original TypeScript demo of the envelope
- [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052) COSE structure,
  [RFC 9053](https://www.rfc-editor.org/rfc/rfc9053) COSE algorithms,
  [RFC 9596](https://www.rfc-editor.org/rfc/rfc9596) COSE `typ` header,
  [RFC 8949](https://www.rfc-editor.org/rfc/rfc8949) CBOR,
  [RFC 3394](https://www.rfc-editor.org/rfc/rfc3394) AES Key Wrap,
  [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) HKDF,
  [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180) HPKE
- [draft-ietf-cose-hpke](https://datatracker.ietf.org/doc/draft-ietf-cose-hpke/)
  COSE-HPKE,
  [draft-ietf-hpke-pq](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/)
  the MLKEM1024-P384 KEM and the SHAKE256 KDF, and
  [draft-ietf-cose-hpke-pq-pqt](https://datatracker.ietf.org/doc/draft-ietf-cose-hpke-pq-pqt/)
  the HPKE-10-KE suite
- [Online Authenticated-Encryption and its Nonce-Reuse Misuse-Resistance](https://eprint.iacr.org/2015/189)
  — the STREAM construction

## License

Dual-licensed under [Apache 2.0](./LICENSE-APACHE) OR [MIT](./LICENSE-MIT).
