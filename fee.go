// Package fee composes the FEE (Filecoin Encryption Envelope) primitives
// into a single, small public API for encrypting and decrypting whole objects.
//
// The cryptographic building blocks each live in a sub-package and are
// deliberately unaware of one another:
//
//   - fee/cose      — the COSE_Encrypt (tag 96) / COSE_Encrypt0 (tag 16)
//     envelope with a detached payload, and the Enc_structure that
//     authenticates the protected header as AEAD additional data (AAD).
//   - fee/aesstream — the chunked AES-256-GCM-STREAM body cipher: it seals the
//     plaintext under a per-object content-encryption key (CEK) and a random
//     base nonce.
//   - fee/ecdhkw    — the ECDH-ES+A256KW key wrap over X25519: it encrypts the
//     CEK to a recipient's X25519 public key.
//   - fee/aeskw     — RFC 3394 AES Key Wrap (A256KW): it wraps the CEK directly
//     under a symmetric key-encryption key (KEK).
//   - fee/hpkekw    — HPKE key encryption with the hybrid post-quantum KEM
//     MLKEM1024-P384: it encrypts the CEK to a recipient's HPKE public key.
//
// This package sequences them so callers do not have to. [Encrypt] generates a
// fresh CEK, seals the plaintext with the STREAM body cipher, wraps the CEK to
// each [Recipient], and encodes the COSE envelope; [Decrypt] reverses the
// process, locating the recipient that a [RecipientUnwrapper] holds the key for,
// recovering the CEK, and streaming out the plaintext.
//
// # Recipients and content-encryption keys
//
// The body is sealed under a single content-encryption key (CEK). Two concerns
// are independent: which algorithm wraps the CEK, and how the CEK reaches the
// decryptor.
//
// A CEK can be carried in the envelope as one or more COSE_Recipient entries
// (a COSE_Encrypt, tag 96), each normally named by a caller-supplied key id
// (kid — opaque to this package, e.g. a DID verification method ID). Three
// wrap algorithms are available and may be mixed in one envelope; on decrypt
// the caller never selects the algorithm, the recipient's COSE header does:
//
//   - ECDH-ES+A256KW to an X25519 public key: [NewECDHESRecipient] /
//     [NewECDHESUnwrapper].
//   - A256KW under a symmetric KEK: [NewA256KWRecipient] / [NewA256KWUnwrapper].
//   - HPKE to an MLKEM1024-P384 public key, a hybrid of ML-KEM-1024 and P-384
//     that resists a quantum attacker: [NewHPKERecipient] / [NewHPKEUnwrapper].
//     The suite is HPKE-10-KE (draft-ietf-cose-hpke-pq-pqt), written with
//     the private-use algorithm -65794 until IANA assigns HPKE-10-KE a value.
//
// Every recipient of an envelope wraps the same CEK, so the envelope is only
// as strong as its weakest recipient: an X25519 recipient next to an HPKE one
// leaves the CEK open to a quantum attacker.
//
// Alternatively the CEK can be managed out of band — generated or unwrapped by a
// custody service and handed to this package directly. [EncryptWithCEK] seals
// under a caller-provided CEK, and with no recipients it emits a recipient-less
// COSE_Encrypt0 (tag 16); [DecryptWithCEK] decrypts with a caller-provided CEK,
// accepting either tag and ignoring any recipients.
//
// # Wire format
//
// The blob is the detached-payload convention: the encoded COSE envelope
// immediately followed by the STREAM ciphertext (envelope || ciphertext). The
// body protected header carries every FEE content parameter, so the envelope AAD
// authenticates all of them: the envelope type ([EnvelopeType]), the body
// algorithm (chunked AES-256-GCM-STREAM), the STREAM base nonce in the COSE iv
// parameter, the plaintext chunk size, the plaintext length when it is known,
// and application metadata when the caller sets it ([WithAppMetadata]). The
// body unprotected header is empty. These conventions follow FRC-0120 and the
// FEE cross-implementation vectors (see fee/vectors).
//
// # Streaming
//
// Both directions stream with O(chunk size) memory. [Encrypt] returns an
// io.ReadCloser over envelope||ciphertext, produced as the plaintext is read;
// [Decrypt] reads only the (small) envelope header up front and streams the
// detached ciphertext from its source on demand. Neither buffers the whole
// object.
//
// # Byte ranges
//
// [DecryptRange] serves one plaintext byte range of a stored blob without
// fetching or decrypting the rest of it: it decodes the envelope header, recovers
// the CEK exactly as [Decrypt] does, and reads only the ciphertext chunks the
// range overlaps. [DecryptRangeWithCEK] is its external-CEK counterpart, and
// [PlaintextSize] answers an object's decrypted size from the header alone, with
// no key material. Callers that hold raw ciphertext spans rather than a blob can
// use the underlying primitives in fee/aesstream directly.
//
// A store that keeps metadata beside its blobs can drop the header read too.
// [Encrypt] reports the envelope parameters a range decrypt needs as a
// [BodyDescriptor]; persisting those and passing them to
// [DecryptRangeWithCEK] as its desc argument serves a range with no envelope
// round trip at all, and [BodyDescriptor.PlaintextSize] answers a HEAD from
// the same record.
//
// # Scope
//
// This package sequences the primitives and adds no cryptography of its own.
package fee

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"

	"github.com/filecoin-project/go-fee/aesstream"
	"github.com/filecoin-project/go-fee/cose"
)

// EnvelopeType is the COSE "typ" (RFC 9596, header label 16) that every FEE
// envelope is pinned to. [Encrypt] writes it into the body protected header and
// [Decrypt] requires it on decode, so a blob that is not a FEE envelope is
// rejected before any key material is touched. Its value is the one FRC-0120
// defines.
const EnvelopeType = "application/vnd.filecoin-encryption+cose"

// algChunkedAES256GCMStream is the FEE private-use COSE algorithm id for the
// chunked AES-256-GCM-STREAM body cipher (fee/aesstream). It is the body
// protected header's alg value; [Decrypt] checks it so an envelope sealed with a
// different body cipher is refused rather than mis-decrypted.
const algChunkedAES256GCMStream int64 = -65793

// FEE body header labels. All of them belong in the body protected header,
// where every chunk's AAD authenticates them; an envelope that carries any of
// them, or the iv, in its unprotected header is malformed.
const (
	// labelChunkSize holds the STREAM plaintext chunk size, in bytes. It is
	// required. FRC-0120 places it at -1, a label whose meaning COSE scopes to
	// the algorithm (RFC 9052 §3.1), here chunked AES-256-GCM-STREAM.
	labelChunkSize int64 = -1
	// labelPlaintextLength holds the exact plaintext length, in bytes. It is
	// emitted only when the length is known before encryption
	// ([WithPlaintextLength]) and is not required to decrypt. Each plaintext
	// length has one valid ciphertext length, so a reader checks it against
	// the blob size and detects any truncation, even a range that never reads
	// the final chunk.
	labelPlaintextLength int64 = -65789
	// labelAppMetadata holds application metadata: a string-keyed map that
	// this package carries authenticated and does not interpret. It is written
	// only when [WithAppMetadata] is given.
	labelAppMetadata int64 = -65792
)

// bodyContentLabels are the body header parameters FEE requires to be
// protected; [validateBodyParams] rejects any of them in the unprotected
// header.
var bodyContentLabels = []int64{
	cose.HeaderLabelAlg, cose.HeaderLabelType, cose.HeaderLabelIV,
	labelChunkSize, labelPlaintextLength, labelAppMetadata,
}

// bodyUnderstoodLabels are the body header parameters this package knows how
// to process, so an envelope may list them as critical (crit, label 2). crit
// itself is excluded: listing it would be circular.
var bodyUnderstoodLabels = map[int64]bool{
	cose.HeaderLabelAlg: true, cose.HeaderLabelContentType: true,
	cose.HeaderLabelIV: true, cose.HeaderLabelType: true,
	labelChunkSize: true, labelPlaintextLength: true, labelAppMetadata: true,
}

// MaxPlaintextLength is the largest plaintext length an envelope may declare:
// 2^53 - 1, JavaScript's largest safe integer. The Synapse SDK rejects a larger
// declared length, so a decoder rejects one as malformed and [WithPlaintextLength]
// refuses to write one. It is about 8 PiB, far beyond any real object.
const MaxPlaintextLength = maxSafeInteger

// maxSafeInteger is JavaScript's largest safe integer, 2^53 - 1. The Synapse
// SDK rejects any envelope with an integer outside ±maxSafeInteger anywhere in
// its headers, so a decoder here does too (see checkSafeIntegers).
const maxSafeInteger = 1<<53 - 1

// MaxEnvelopeSize is the largest encoded envelope, outer tag included, that
// any decrypt path accepts: 1 MiB, the Synapse SDK's limit. Reading stops once
// this much input has failed to complete an envelope, which fails with an
// error matching cose.ErrTooLarge. It still admits hundreds of recipients: an
// A256KW or ECDH-ES+A256KW entry is about a hundred bytes and an HPKE entry
// about 1.7 KB.
const MaxEnvelopeSize = 1 << 20

// envelopeDecodeOptions are the cose decode rules every FEE envelope is held
// to: the FEE envelope type, one accepted CBOR encoding (definite lengths,
// shortest-form arguments, no floats), and at most MaxEnvelopeSize bytes.
var envelopeDecodeOptions = []cose.DecodeOption{
	cose.WithExpectedType(EnvelopeType),
	cose.WithStrictEncoding(),
	cose.WithMaxSize(MaxEnvelopeSize),
}

// checkSafeIntegers rejects a header holding an integer outside
// ±maxSafeInteger anywhere in it: as a label, a value, or nested in an array
// or map, map keys included. COSE allows any 64-bit integer, but the Synapse
// SDK rejects these, so an envelope that carries one cannot be read by both
// libraries. where names the header in the error.
func checkSafeIntegers(h cose.Header, where string) error {
	if err := checkSafeValue(map[any]any(h)); err != nil {
		return fmt.Errorf("%w: %s header: %w", ErrMalformedEnvelope, where, err)
	}
	return nil
}

// checkSafeValue reports the first integer in v outside ±maxSafeInteger. The
// CBOR decoder bounds how deeply v nests.
func checkSafeValue(v any) error {
	switch x := v.(type) {
	case int64:
		if x > maxSafeInteger || x < -maxSafeInteger {
			return fmt.Errorf("integer %d is outside ±(2^53 - 1)", x)
		}
	case uint64, big.Int, *big.Int:
		return fmt.Errorf("integer %v is outside ±(2^53 - 1)", x)
	case []any:
		for _, e := range x {
			if err := checkSafeValue(e); err != nil {
				return err
			}
		}
	case map[any]any:
		for k, e := range x {
			if err := checkSafeValue(k); err != nil {
				return err
			}
			if err := checkSafeValue(e); err != nil {
				return err
			}
		}
	}
	return nil
}

// envelopeDecodeError reports a cose decode failure. One caused by the
// envelope's bytes is also [ErrMalformedEnvelope]; one caused by reading them,
// or by a caller error, keeps only its own classification.
func envelopeDecodeError(err error) error {
	for _, malformed := range []error{
		cose.ErrMalformed, cose.ErrNotEncrypt, cose.ErrUnexpectedType,
		cose.ErrDetachedPayload, cose.ErrNoRecipients, cose.ErrInvalidLabel,
	} {
		if errors.Is(err, malformed) {
			return fmt.Errorf("%w: decoding envelope: %w", ErrMalformedEnvelope, err)
		}
	}
	return fmt.Errorf("fee: decoding envelope: %w", err)
}

// checkDisjoint rejects a header pair that carries any label in both its
// protected and unprotected maps. RFC 9052 §3 would let a reader prefer the
// protected copy; refusing the overlap instead leaves every reader one value to
// read.
func checkDisjoint(h cose.Headers) error {
	for label := range h.Protected {
		if h.Unprotected.Has(label) {
			return fmt.Errorf("%w: header %v is in both the protected and unprotected maps", ErrMalformedEnvelope, label)
		}
	}
	return nil
}

// checkCrit processes a header pair's crit parameter (label 2, RFC 9052 §3.1):
// it must be protected, it must be a non-empty array of labels, and every label
// it names must be one the caller understands and must be present in the same
// protected map. An envelope that marks a parameter critical which this
// package cannot process is malformed rather than read with that parameter
// ignored.
func checkCrit(h cose.Headers, understood map[int64]bool) error {
	if h.Unprotected.Has(cose.HeaderLabelCrit) {
		return fmt.Errorf("%w: crit must be protected", ErrMalformedEnvelope)
	}
	v, ok := h.Protected.Get(cose.HeaderLabelCrit)
	if !ok {
		return nil
	}
	labels, ok := v.([]any)
	if !ok || len(labels) == 0 {
		return fmt.Errorf("%w: crit must be a non-empty array of labels", ErrMalformedEnvelope)
	}
	for _, l := range labels {
		n, ok := l.(int64)
		if !ok || !understood[n] {
			return fmt.Errorf("%w: crit names header %v, which this package does not understand", ErrMalformedEnvelope, l)
		}
		if !h.Protected.Has(n) {
			return fmt.Errorf("%w: crit names header %d, which the protected header does not carry", ErrMalformedEnvelope, n)
		}
	}
	return nil
}

// Sentinel errors. Decrypt failures that originate in a sub-package are wrapped
// rather than replaced, so errors.Is still matches the sub-package sentinel
// (e.g. cose.ErrMalformed, aeskw.ErrIntegrity, aesstream.ErrCorrupted) in
// addition to the fee-level classification here.
var (
	// ErrNoRecipients means Encrypt was called with no recipients. Encrypt
	// wraps a freshly generated CEK, so it needs at least one recipient to be
	// recoverable; use EncryptWithCEK for a recipient-less (external-CEK) envelope.
	ErrNoRecipients = errors.New("fee: at least one recipient is required")

	// ErrNoMatchingRecipient means no recipient in the envelope could be
	// unwrapped with the unwrapper's keys: none was a candidate for any key, or
	// every candidate was wrapped to a different key. In the second case the
	// error also wraps the last failure's cause: aeskw.ErrIntegrity for an
	// A256KW or ECDH-ES+A256KW recipient, hpkekw.ErrOpen for an HPKE one.
	ErrNoMatchingRecipient = errors.New("fee: no envelope recipient could be unwrapped with the unwrapper's keys")

	// ErrUnwrapAttemptLimit means Decrypt or DecryptRange gave up after
	// MaxUnwrapAttempts failed recipient unwraps.
	ErrUnwrapAttemptLimit = errors.New("fee: recipient unwrap attempt limit reached")

	// ErrNoRecipientsInEnvelope means Decrypt was given a recipient-less
	// COSE_Encrypt0 (tag 16) envelope; recover it with DecryptWithCEK instead.
	ErrNoRecipientsInEnvelope = errors.New("fee: envelope carries no recipients; use DecryptWithCEK")

	// ErrUnsupportedBodyAlg means the envelope's body algorithm header is absent
	// or is not the FEE chunked AES-256-GCM-STREAM cipher.
	ErrUnsupportedBodyAlg = errors.New("fee: unsupported body algorithm")

	// ErrMalformedEnvelope means the envelope's bytes are not a valid FEE
	// envelope: they do not decode as one (the error also wraps the cose
	// sentinel, such as cose.ErrMalformed or cose.ErrUnexpectedType), a
	// required body header was missing or had the wrong type, or a declared
	// parameter was out of range. A failure to read the envelope from its
	// source is not reported as ErrMalformedEnvelope.
	ErrMalformedEnvelope = errors.New("fee: malformed FEE envelope")

	// ErrNilUnwrapper means Decrypt was given a nil RecipientUnwrapper.
	ErrNilUnwrapper = errors.New("fee: nil recipient unwrapper")

	// ErrInvalidCEK means a content-encryption key, whether caller-provided (see
	// EncryptWithCEK / DecryptWithCEK) or recovered by unwrapping a recipient,
	// was not 32 bytes or was all zeros.
	ErrInvalidCEK = errors.New("fee: content-encryption key must be 32 bytes and not all zeros")

	// ErrPlaintextLengthMismatch means the plaintext length declared via
	// WithPlaintextLength did not match the number of bytes actually read; it
	// surfaces from the returned reader, and the envelope's declared length
	// (already written) is not to be trusted.
	ErrPlaintextLengthMismatch = errors.New("fee: plaintext did not match the declared plaintext length")

	// ErrInvalidAppMetadata means the metadata given to WithAppMetadata holds
	// a value of an unsupported type, or one that no decrypt path would
	// accept.
	ErrInvalidAppMetadata = errors.New("fee: invalid application metadata")
)

// encryptConfig holds the resolved, optional Encrypt parameters.
type encryptConfig struct {
	chunkSize       int
	plaintextLength int64          // < 0 means unknown (plaintext length omitted)
	appMetadata     map[string]any // nil means none (application metadata omitted)
}

// EncryptOption configures [Encrypt] and [EncryptWithCEK].
type EncryptOption func(*encryptConfig)

// WithChunkSize sets the STREAM plaintext chunk size, in bytes. A value of 0
// (or an unset option) selects [aesstream.DefaultChunkSize] (256 KiB); any other
// value must be in [aesstream.MinChunkSize, aesstream.MaxChunkSize]. The chosen
// size is recorded in the envelope, so [Decrypt] recovers it.
func WithChunkSize(n int) EncryptOption {
	return func(c *encryptConfig) { c.chunkSize = n }
}

// WithPlaintextLength declares the total plaintext length in bytes, such as
// the Content-Length of an upload being encrypted. When set to a non-negative
// value, the envelope records it in the protected header, which lets a reader
// detect a truncated blob from its size alone, and the returned reader fails
// with [ErrPlaintextLengthMismatch] if the plaintext turns out to be a
// different length.
//
// n must be at most [MaxPlaintextLength]; a larger n fails the encrypt call
// before any plaintext is read.
//
// A negative n is treated as "unknown", identical to not calling this option: a
// caller propagating an unknown HTTP Content-Length as -1 gets the unset
// behavior (no recorded length, no mismatch check) rather than an error. When
// unknown, the length is omitted — the object still decrypts, and range
// decryption derives the geometry from the ciphertext length alone.
func WithPlaintextLength(n int64) EncryptOption {
	return func(c *encryptConfig) { c.plaintextLength = n }
}

// WithAppMetadata records m as the envelope's application metadata, in the
// protected header: for instance the salt a derived CEK was derived with. This
// package authenticates it and does not interpret it. A nil m is the same as
// not calling this option; an empty one is written as an empty map.
//
// A value may be a string, an integer, a bool, nil, a []byte, a []any, a
// map[string]any, or a map[any]any keyed by strings and integers. A value of
// any other type, or one a decrypt path would refuse, fails the encrypt call
// with [ErrInvalidAppMetadata] before any plaintext is read.
//
// The metadata is not encrypted: anyone who holds the blob can read it. It is
// part of [BodyDescriptor.AAD], so a cached descriptor grows with it, and it
// counts toward [MaxEnvelopeSize] (cose.ErrTooLarge).
func WithAppMetadata(m map[string]any) EncryptOption {
	return func(c *encryptConfig) { c.appMetadata = m }
}

// Encrypt seals plaintext into a FEE envelope (a COSE_Encrypt, tag 96) addressed
// to recipients and returns a reader over the wire blob: the encoded envelope
// immediately followed by the detached STREAM ciphertext (envelope||ciphertext).
//
// It generates a fresh content-encryption key (CEK) and base nonce, wraps the
// CEK to each recipient, and streams the plaintext through the chunked
// AES-256-GCM-STREAM body cipher, so both plaintext and ciphertext flow with
// O(chunk size) memory. The same CEK is wrapped to every recipient, so any one
// of them can recover the object. recipients must be non-empty (the generated
// CEK would otherwise be unrecoverable); a nil or invalid recipient is reported
// before any plaintext is read, as is an envelope larger than
// [MaxEnvelopeSize] (cose.ErrTooLarge), which no decrypt path would accept. To
// seal under a CEK you already hold, or a recipient-less envelope, use
// [EncryptWithCEK].
//
// The plaintext is pulled through the body cipher as the returned reader is
// read (no goroutine or pipe stands between them), and the reader implements
// io.WriterTo, so an io.Copy from it writes each sealed chunk whole. A
// plaintext read failure surfaces as a non-EOF error from the reader's Read,
// and ends the stream before its final chunk. Close releases the reader; a
// caller that abandons a partial read should still Close it.
//
// The second result is the envelope parameters a later range decrypt needs, for a
// caller that wants to cache them rather than re-read the header; see
// [BodyDescriptor]. It is complete on return, before any plaintext is read, so a
// writer can record it while the upload is still streaming. Callers with no use
// for it discard it.
func Encrypt(plaintext io.Reader, recipients []Recipient, opts ...EncryptOption) (io.ReadCloser, BodyDescriptor, error) {
	if len(recipients) == 0 {
		return nil, BodyDescriptor{}, ErrNoRecipients
	}
	cek := make([]byte, aesstream.KeySize)
	if _, err := rand.Read(cek); err != nil {
		return nil, BodyDescriptor{}, fmt.Errorf("fee: generating content-encryption key: %w", err)
	}
	// encryptStream copies the CEK into the body cipher and wraps it to the
	// recipients (synchronously, before it returns), so our generated copy can be
	// wiped once it returns — on every path.
	defer zero(cek)
	return encryptStream(plaintext, cek, recipients, opts...)
}

// EncryptWithCEK is [Encrypt] with a caller-provided content-encryption key
// instead of a freshly generated one — for when the CEK is managed out of band
// (derived from a master key, or issued by a custody service). cek must be 32
// bytes (AES-256) and not all zeros, or the call fails with [ErrInvalidCEK].
//
// With one or more recipients it produces a COSE_Encrypt (tag 96) that also
// carries the wrapped CEK; with no recipients it produces a recipient-less
// COSE_Encrypt0 (tag 16). Pair it with [DecryptWithCEK] to recover without an
// in-envelope unwrap.
//
// The caller MUST NOT use a cek for more than one encryption, as FRC-0120
// requires; a retry of the same plaintext or an aborted attempt is another
// encryption. A derived cek therefore needs an input that changes every time,
// such as a random salt: one derived from the object's identifier alone repeats
// when the object is encrypted again. Unlike [Encrypt], which draws a fresh
// CEK each call, this seals under a caller-supplied key — so the only
// cross-envelope nonce separation is the random base nonce, which is
// [aesstream.BaseNonceSize] (7) bytes. Under a reused CEK, two envelopes
// drawing the same base nonce reuse an AES-GCM (key, nonce) pair, which is
// catastrophic (keystream reuse + tag forgery), and a 7-byte random nonce
// collides at a ~2^28-envelope birthday bound. The wire format is fixed by the
// FEE spec, so this is a caller obligation, not something this package can
// enforce.
//
// The caller retains ownership of cek: it is copied into the body cipher (and
// wrapped to any recipients) but neither retained nor wiped by this call.
//
// As with [Encrypt], the second result carries the envelope parameters a later
// range decrypt needs; see [BodyDescriptor]. They are reported for a
// recipient-less COSE_Encrypt0 exactly as for a COSE_Encrypt.
func EncryptWithCEK(plaintext io.Reader, cek []byte, recipients []Recipient, opts ...EncryptOption) (io.ReadCloser, BodyDescriptor, error) {
	if err := checkCEK(cek); err != nil {
		return nil, BodyDescriptor{}, err
	}
	return encryptStream(plaintext, cek, recipients, opts...)
}

// encryptStream is the shared core of Encrypt and EncryptWithCEK: it seals
// plaintext under cek and returns a streaming reader over envelope||ciphertext.
// With no recipients it emits a COSE_Encrypt0 (tag 16); otherwise a COSE_Encrypt
// (tag 96). It does not modify or wipe cek.
//
// It also does not retain cek past its own return: the recipient wraps and the
// aesstream.NewEncryptReader that internalizes the CEK (into a GCM AEAD) both
// run synchronously before encryptStream returns, so a caller may wipe cek as
// soon as it returns — even though the returned reader has not been read. The
// body cipher works from its internalized key, never from the cek slice.
func encryptStream(plaintext io.Reader, cek []byte, recipients []Recipient, opts ...EncryptOption) (io.ReadCloser, BodyDescriptor, error) {
	if plaintext == nil {
		return nil, BodyDescriptor{}, errors.New("fee: nil plaintext reader")
	}
	for i, r := range recipients {
		if r == nil {
			return nil, BodyDescriptor{}, fmt.Errorf("fee: recipient %d is nil", i)
		}
		if err := r.validate(); err != nil {
			return nil, BodyDescriptor{}, fmt.Errorf("fee: recipient %d: %w", i, err)
		}
	}

	cfg := encryptConfig{chunkSize: aesstream.DefaultChunkSize, plaintextLength: -1}
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.chunkSize == 0 {
		cfg.chunkSize = aesstream.DefaultChunkSize
	}
	if cfg.chunkSize < aesstream.MinChunkSize || cfg.chunkSize > aesstream.MaxChunkSize {
		// An out-of-range WithChunkSize is an invalid argument on the encrypt
		// path — no envelope exists yet — so it is not ErrMalformedEnvelope (a
		// decode-side classification). Surface aesstream.ErrChunkSize, the same
		// sentinel aesstream.NewWriter would return for this size.
		return nil, BodyDescriptor{}, fmt.Errorf("fee: chunk size %d: %w", cfg.chunkSize, aesstream.ErrChunkSize)
	}
	if cfg.plaintextLength > MaxPlaintextLength {
		return nil, BodyDescriptor{}, fmt.Errorf("fee: plaintext length %d exceeds MaxPlaintextLength (%d)", cfg.plaintextLength, int64(MaxPlaintextLength))
	}
	var appMetadata map[any]any
	if cfg.appMetadata != nil {
		m, err := normalizeAppMetadata(cfg.appMetadata)
		if err != nil {
			return nil, BodyDescriptor{}, err
		}
		appMetadata = m
	}

	baseNonce, err := aesstream.NewBaseNonce()
	if err != nil {
		return nil, BodyDescriptor{}, fmt.Errorf("fee: generating base nonce: %w", err)
	}

	// The body header is fixed before encryption, and every parameter in it is
	// protected (authenticated through the Enc_structure AAD): the algorithm,
	// envelope type, base nonce, chunk size, the plaintext length when it is
	// known, and application metadata when it is set. The unprotected header is
	// empty.
	protected := cose.Header{}.
		Set(cose.HeaderLabelAlg, algChunkedAES256GCMStream).
		Set(cose.HeaderLabelType, EnvelopeType).
		Set(cose.HeaderLabelIV, baseNonce).
		Set(labelChunkSize, int64(cfg.chunkSize))
	if cfg.plaintextLength >= 0 {
		protected.Set(labelPlaintextLength, cfg.plaintextLength)
	}
	if appMetadata != nil {
		protected.Set(labelAppMetadata, appMetadata)
	}
	headers := cose.Headers{
		Protected:   protected,
		Unprotected: cose.Header{},
	}

	// Wrap the CEK to each recipient (none → a recipient-less envelope). All the
	// fallible header work happens here, before the pipe is created, so an error
	// returns before the pipe exists and can never orphan a PipeReader/PipeWriter
	// pair.
	entries := make([]*cose.Recipient, len(recipients))
	for i, r := range recipients {
		entry, werr := r.wrap(cek)
		if werr != nil {
			return nil, BodyDescriptor{}, werr
		}
		entries[i] = entry
	}

	// One envelope drives both the AAD and the encoded header. Recipient presence
	// alone selects the form — a COSE_Encrypt (tag 96) when present, a
	// recipient-less COSE_Encrypt0 (tag 16) when not — and the Enc_structure
	// context tracks it. The AAD binds the protected header into every STREAM
	// chunk.
	env := &cose.Envelope{Headers: headers, Recipients: entries}
	aad, err := env.EncStructure(nil)
	if err != nil {
		return nil, BodyDescriptor{}, fmt.Errorf("fee: building envelope AAD: %w", err)
	}
	header, err := env.Encode()
	if err != nil {
		return nil, BodyDescriptor{}, fmt.Errorf("fee: encoding envelope: %w", err)
	}
	// An envelope no decrypt path would accept is refused here, before any
	// plaintext is read.
	if len(header) > MaxEnvelopeSize {
		return nil, BodyDescriptor{}, fmt.Errorf("fee: envelope is %d bytes, over the %d-byte limit: %w", len(header), MaxEnvelopeSize, cose.ErrTooLarge)
	}
	if appMetadata != nil {
		if _, err := aadBodyParams(aad); err != nil {
			return nil, BodyDescriptor{}, fmt.Errorf("%w: no decrypt path would accept it: %v", ErrInvalidAppMetadata, err)
		}
	}

	// Every fallible step above has succeeded, so the body cipher can be
	// built; NewEncryptReader's own validation (key, base nonce, chunk size) is
	// already satisfied here. The cipher pulls plaintext as the returned reader
	// is read: no goroutine, no pipe, and each sealed chunk reaches the consumer
	// in one piece (see aesstream.EncryptReader).
	src := plaintext
	if cfg.plaintextLength >= 0 {
		src = &lengthCheckedReader{r: plaintext, declared: cfg.plaintextLength}
	}
	body, err := aesstream.NewEncryptReader(src, aesstream.Config{
		Key:       cek,
		BaseNonce: baseNonce,
		AAD:       aad,
		ChunkSize: cfg.chunkSize,
	})
	if err != nil {
		return nil, BodyDescriptor{}, fmt.Errorf("fee: initializing body cipher: %w", err)
	}

	// Every value the descriptor reports is fixed above, before any plaintext is
	// read, so a caller can record it while the upload is still streaming. The
	// clone keeps it independent of the buffers the cipher and the encoded header
	// were built from.
	descriptor := BodyDescriptor{
		HeaderLen: int64(len(header)),
		AAD:       aad,
	}.clone()
	return &encryptReader{header: header, body: body}, descriptor, nil
}

// lengthCheckedReader enforces [WithPlaintextLength]: it passes plaintext
// through and turns the source's EOF into [ErrPlaintextLengthMismatch] when the
// byte count differs from the declared length (and fails as soon as the
// count exceeds it). The body cipher sees a read error, not EOF, so it never
// seals the final chunk: the ciphertext produced so far is truncated and
// fails to decrypt (aesstream.ErrTruncated) rather than passing as a
// valid-but-mislabeled object.
type lengthCheckedReader struct {
	r        io.Reader
	declared int64
	n        int64
}

func (l *lengthCheckedReader) Read(p []byte) (int, error) {
	n, err := l.r.Read(p)
	l.n += int64(n)
	if l.n > l.declared {
		return n, fmt.Errorf("%w: declared %d, got more", ErrPlaintextLengthMismatch, l.declared)
	}
	if err == io.EOF && l.n != l.declared {
		return n, fmt.Errorf("%w: declared %d, got %d", ErrPlaintextLengthMismatch, l.declared, l.n)
	}
	return n, err
}

// encryptReader is the wire blob [Encrypt] hands back: the encoded envelope
// header, served from memory, followed by the ciphertext the body cipher
// produces as the plaintext is pulled through it.
//
// It implements io.WriterTo so an io.Copy from it writes the header and then
// each sealed chunk whole, rather than in io.Copy's 32 KiB pieces. Close
// releases the body cipher; reads after Close fail.
type encryptReader struct {
	header []byte // the envelope bytes not yet returned
	body   *aesstream.EncryptReader
}

func (e *encryptReader) Read(p []byte) (int, error) {
	if len(e.header) > 0 {
		n := copy(p, e.header)
		e.header = e.header[n:]
		return n, nil
	}
	return e.body.Read(p)
}

func (e *encryptReader) WriteTo(w io.Writer) (int64, error) {
	var total int64
	if len(e.header) > 0 {
		n, err := w.Write(e.header)
		e.header = e.header[n:]
		total += int64(n)
		if err != nil {
			return total, err
		}
		if len(e.header) > 0 {
			return total, io.ErrShortWrite
		}
	}
	n, err := e.body.WriteTo(w)
	return total + n, err
}

func (e *encryptReader) Close() error { return e.body.Close() }

// Decrypt recovers the plaintext from a FEE COSE_Encrypt (tag 96) envelope read
// from src.
//
// It decodes the envelope header from src (requiring the FEE typ), recovers
// the CEK from a recipient with one of unwrap's keys (see [RecipientUnwrapper]
// for the order they are tried in), and returns a streaming reader over the decrypted plaintext. Only the header
// is read up front; the detached ciphertext is streamed from src on demand.
//
// Decryption is streaming: a non-EOF error from the returned reader (see
// fee/aesstream) means the plaintext is incomplete and must be discarded. The
// reader also implements io.Closer; a caller that closes it once done, or on
// abandoning a partial read, lets its chunk buffers be reused by the next
// stream.
//
// If the envelope carries no recipients (a COSE_Encrypt0), Decrypt returns
// [ErrNoRecipientsInEnvelope] — use [DecryptWithCEK]. An envelope larger than
// [MaxEnvelopeSize] fails with an error matching cose.ErrTooLarge after at most
// that many bytes are read. If no recipient can be
// unwrapped with unwrap's keys, it returns [ErrNoMatchingRecipient] (wrapping
// the last failure's cause if a candidate was tried and failed:
// aeskw.ErrIntegrity for A256KW or ECDH-ES+A256KW, hpkekw.ErrOpen for HPKE), or
// [ErrUnwrapAttemptLimit] after [MaxUnwrapAttempts] failures, and no plaintext
// reader is produced.
func Decrypt(src io.Reader, unwrap RecipientUnwrapper) (io.Reader, error) {
	if src == nil {
		return nil, errors.New("fee: nil envelope reader")
	}
	if unwrap == nil {
		return nil, ErrNilUnwrapper
	}

	env, ciphertext, err := cose.DecodeReader(src, envelopeDecodeOptions...)
	if err != nil {
		return nil, envelopeDecodeError(err)
	}
	if len(env.Recipients) == 0 {
		return nil, ErrNoRecipientsInEnvelope
	}
	// The whole envelope, every recipient included, is checked before any key
	// is used.
	if _, err := validateBodyParams(env); err != nil {
		return nil, err
	}

	cek, err := recoverCEK(env.Recipients, unwrap)
	if err != nil {
		return nil, err
	}
	// The recovered CEK is ours; wipe it once openStream has copied it into the
	// body cipher (synchronously, before it returns).
	defer zero(cek)
	if err := checkCEK(cek); err != nil {
		return nil, err
	}

	return openStream(env, ciphertext, cek)
}

// DecryptWithCEK is [Decrypt] with a caller-provided content-encryption key
// instead of one recovered from an in-envelope recipient — for when the CEK was
// obtained out of band (e.g. unwrapped by a custody service). It accepts either
// a COSE_Encrypt (tag 96) or a recipient-less COSE_Encrypt0 (tag 16); any
// recipients are validated but not used. cek must be 32 bytes (AES-256) and
// not all zeros, or the call fails with [ErrInvalidCEK]. The envelope is held
// to the same rules as for Decrypt, [MaxEnvelopeSize] included.
//
// The caller retains ownership of cek: it is copied into the body cipher but
// neither retained nor wiped by this call.
func DecryptWithCEK(src io.Reader, cek []byte) (io.Reader, error) {
	if src == nil {
		return nil, errors.New("fee: nil envelope reader")
	}
	if err := checkCEK(cek); err != nil {
		return nil, err
	}
	env, ciphertext, err := cose.DecodeReader(src, envelopeDecodeOptions...)
	if err != nil {
		return nil, envelopeDecodeError(err)
	}
	return openStream(env, ciphertext, cek)
}

// openStream is the shared core of Decrypt and DecryptWithCEK: given a decoded
// envelope, its detached ciphertext stream, and the content-encryption key, it
// validates the body parameters and returns the streaming plaintext reader.
//
// It does not retain cek past its own return: aesstream.NewReader internalizes
// the CEK (into a GCM AEAD) synchronously before openStream returns, so a caller
// may wipe cek as soon as it returns — even though the returned reader decrypts
// lazily on later reads, which work from the internalized key, never the cek
// slice.
func openStream(env *cose.Envelope, ciphertext io.Reader, cek []byte) (io.Reader, error) {
	body, aad, err := buildBodyParamsWithAAD(env)
	if err != nil {
		return nil, err
	}
	r, err := aesstream.NewReader(ciphertext, body.streamConfig(cek, aad))
	if err != nil {
		return nil, fmt.Errorf("fee: initializing body cipher: %w", err)
	}
	if body.plaintextLength >= 0 {
		return &declaredLengthReader{r: r, declared: body.plaintextLength}, nil
	}
	return r, nil
}

// declaredLengthReader holds a whole-object read to the envelope's declared
// plaintext length, so it accepts exactly the blobs the range path does: a
// stream that authenticates to its end but yields a different length fails
// with [ErrSizeMismatch] instead of a clean EOF.
type declaredLengthReader struct {
	r        *aesstream.Reader
	declared int64
	n        int64
}

// Close releases the underlying reader's chunk buffers (see
// aesstream.Reader.Close).
func (d *declaredLengthReader) Close() error { return d.r.Close() }

func (d *declaredLengthReader) Read(p []byte) (int, error) {
	n, err := d.r.Read(p)
	d.n += int64(n)
	if d.n > d.declared {
		return n, fmt.Errorf("%w: envelope declares %d plaintext bytes, the stream holds more", ErrSizeMismatch, d.declared)
	}
	if err == io.EOF && d.n != d.declared {
		return n, fmt.Errorf("%w: envelope declares %d plaintext bytes, the stream holds %d", ErrSizeMismatch, d.declared, d.n)
	}
	return n, err
}

// bodyParams is the validated STREAM configuration a FEE envelope's body header
// carries: everything fee/aesstream needs to size and locate the detached
// ciphertext apart from the content-encryption key and Enc_structure AAD.
//
// [buildBodyParamsWithAAD] rebuilds that AAD alongside the validated params, and
// [BodyDescriptor] caches the same inputs plus the envelope's encoded length —
// where the ciphertext starts within a stored blob. That is what a caller caches
// and what a range read needs; a whole-object read has neither the number (the
// streaming decoder does not report it) nor a use for it, so the shapes stay
// distinct and [BodyDescriptor.bodyParams] / [BodyDescriptor.aad] convert one
// way.
type bodyParams struct {
	baseNonce []byte
	chunkSize int
	// plaintextLength is the declared plaintext length, or -1 when the
	// envelope does not declare one.
	plaintextLength int64
}

// streamConfig returns the fee/aesstream configuration for decrypting a body
// with these parameters under cek, authenticating aad as the envelope
// Enc_structure. It is the only place FEE body parameters become a stream
// configuration, so the whole-object reader ([openStream]) and the range reader
// ([spanRangeReader]) cannot drift apart in how they configure the cipher.
func (b bodyParams) streamConfig(cek, aad []byte) aesstream.Config {
	return aesstream.Config{
		Key:       cek,
		BaseNonce: b.baseNonce,
		AAD:       aad,
		ChunkSize: b.chunkSize,
	}
}

// validateBodyParams checks a decoded envelope's headers — every recipient is
// well formed (see [validateRecipient]), no body label is in both buckets,
// every integer is within ±(2^53 - 1), every FEE parameter is protected, the
// algorithm is the chunked AES-256-GCM-STREAM cipher, the base nonce (iv) is
// present and 7 bytes, the chunk size is present and in range, content_type
// and app_metadata have the types the wire format allows, and a declared
// plaintext length is from 0 to [MaxPlaintextLength].
//
// It is shared by the whole-object path's AAD-building resolution
// ([buildBodyParamsWithAAD]) and the header-only sizing path ([PlaintextSize]),
// so both accept exactly the same envelopes and report the same errors for a
// body header they cannot honour.
func validateBodyParams(env *cose.Envelope) (bodyParams, error) {
	if err := checkCrit(env.Headers, bodyUnderstoodLabels); err != nil {
		return bodyParams{}, err
	}
	if err := checkDisjoint(env.Headers); err != nil {
		return bodyParams{}, err
	}
	if err := checkSafeIntegers(env.Headers.Protected, "protected"); err != nil {
		return bodyParams{}, err
	}
	if err := checkSafeIntegers(env.Headers.Unprotected, "unprotected"); err != nil {
		return bodyParams{}, err
	}
	if err := validateRecipients(env.Recipients); err != nil {
		return bodyParams{}, err
	}
	// The nonce is the iv, never rebuilt from a Partial IV, so a Partial IV in
	// either bucket would be a second, conflicting instruction for it.
	if env.Headers.Protected.Has(cose.HeaderLabelPartialIV) || env.Headers.Unprotected.Has(cose.HeaderLabelPartialIV) {
		return bodyParams{}, fmt.Errorf("%w: Partial IV is not supported", ErrMalformedEnvelope)
	}

	// Every FEE parameter belongs in the protected header, where the AAD
	// authenticates it. A copy in the unprotected header would be
	// unauthenticated and ambiguous, so it makes the envelope malformed.
	for _, label := range bodyContentLabels {
		if env.Headers.Unprotected.Has(label) {
			return bodyParams{}, fmt.Errorf("%w: header %d must be protected", ErrMalformedEnvelope, label)
		}
	}

	alg, ok := env.Headers.Protected.Int(cose.HeaderLabelAlg)
	if !ok {
		return bodyParams{}, fmt.Errorf("%w: body algorithm header missing or not an integer", ErrUnsupportedBodyAlg)
	}
	if alg != algChunkedAES256GCMStream {
		return bodyParams{}, fmt.Errorf("%w: body algorithm %d is not chunked AES-256-GCM-STREAM", ErrUnsupportedBodyAlg, alg)
	}

	baseNonce, ok := env.Headers.Protected.Bytes(cose.HeaderLabelIV)
	if !ok {
		return bodyParams{}, fmt.Errorf("%w: missing iv (base nonce)", ErrMalformedEnvelope)
	}
	// Checked here rather than left to the cipher, so the header-only sizing
	// path refuses the same envelopes as the decrypting ones.
	if len(baseNonce) != aesstream.BaseNonceSize {
		return bodyParams{}, fmt.Errorf("%w: iv (base nonce) is %d bytes, want %d", ErrMalformedEnvelope, len(baseNonce), aesstream.BaseNonceSize)
	}

	// content_type is informational and otherwise ignored, but its type is
	// part of the wire format: a text string or a non-negative integer. It
	// may be in either bucket, and checkDisjoint has ensured it is in at most
	// one.
	contentType, ok := env.Headers.Protected.Get(cose.HeaderLabelContentType)
	if !ok {
		contentType, ok = env.Headers.Unprotected.Get(cose.HeaderLabelContentType)
	}
	if ok {
		switch ct := contentType.(type) {
		case string:
		case int64:
			if ct < 0 {
				return bodyParams{}, fmt.Errorf("%w: content_type %d is negative", ErrMalformedEnvelope, ct)
			}
		default:
			return bodyParams{}, fmt.Errorf("%w: content_type is neither a text string nor a non-negative integer", ErrMalformedEnvelope)
		}
	}

	chunkSize, ok := env.Headers.Protected.Int(labelChunkSize)
	if !ok {
		return bodyParams{}, fmt.Errorf("%w: chunk-size header missing or not an integer", ErrMalformedEnvelope)
	}
	if chunkSize < int64(aesstream.MinChunkSize) || chunkSize > int64(aesstream.MaxChunkSize) {
		return bodyParams{}, fmt.Errorf("%w: declared chunk size %d out of range [%d, %d]",
			ErrMalformedEnvelope, chunkSize, aesstream.MinChunkSize, aesstream.MaxChunkSize)
	}

	// app_metadata is carried authenticated and otherwise ignored, but its shape
	// is part of the wire format: a map with text-string keys.
	if v, ok := env.Headers.Protected.Get(labelAppMetadata); ok {
		m, ok := v.(map[any]any)
		if !ok {
			return bodyParams{}, fmt.Errorf("%w: app_metadata is not a map", ErrMalformedEnvelope)
		}
		for k := range m {
			if _, ok := k.(string); !ok {
				return bodyParams{}, fmt.Errorf("%w: app_metadata key %v is not a text string", ErrMalformedEnvelope, k)
			}
		}
	}

	plaintextLength := int64(-1)
	if env.Headers.Protected.Has(labelPlaintextLength) {
		n, ok := env.Headers.Protected.Int(labelPlaintextLength)
		if !ok || n < 0 || n > MaxPlaintextLength {
			return bodyParams{}, fmt.Errorf("%w: plaintext-length header is not an integer from 0 to %d", ErrMalformedEnvelope, int64(MaxPlaintextLength))
		}
		plaintextLength = n
	}

	return bodyParams{baseNonce: baseNonce, chunkSize: int(chunkSize), plaintextLength: plaintextLength}, nil
}

// buildBodyParamsWithAAD validates the body headers and rebuilds the
// Enc_structure AAD that the encoder bound into every chunk.
func buildBodyParamsWithAAD(env *cose.Envelope) (bodyParams, []byte, error) {
	body, err := validateBodyParams(env)
	if err != nil {
		return bodyParams{}, nil, err
	}

	// The decrypt-side AAD is rebuilt from the decoded envelope, using the
	// Enc_structure context that matches its tag — byte-identical to the value
	// the encoder bound into every chunk.
	aad, err := env.EncStructure(nil)
	if err != nil {
		return bodyParams{}, nil, fmt.Errorf("fee: building envelope AAD: %w", err)
	}

	return body, aad, nil
}

// checkCEK reports whether a content-encryption key is usable by the FEE body
// cipher: exactly 32 bytes and not all zeros. It is the one spelling of the
// check every entry point applies, to caller-provided keys and to keys
// recovered by unwrapping alike, so they all report ErrInvalidCEK the same way.
func checkCEK(cek []byte) error {
	if len(cek) != aesstream.KeySize {
		return fmt.Errorf("%w, got %d bytes", ErrInvalidCEK, len(cek))
	}
	for _, b := range cek {
		if b != 0 {
			return nil
		}
	}
	return fmt.Errorf("%w, got an all-zero key", ErrInvalidCEK)
}

// zero overwrites b, a best-effort wipe of the CEK once it has been copied into
// the body cipher (and, on encrypt, wrapped to every recipient). It wraps the
// built-in clear so callers can defer it (a bare defer clear(b) is not allowed);
// like the loop it replaced, it is best-effort — Go does not guarantee the write
// survives dead-store elimination.
func zero(b []byte) {
	clear(b)
}
