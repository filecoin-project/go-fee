package fee

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"errors"
	"fmt"

	"github.com/filecoin-project/go-fee/aeskw"
	"github.com/filecoin-project/go-fee/aesstream"
	"github.com/filecoin-project/go-fee/cose"
	"github.com/filecoin-project/go-fee/ecdhkw"
	"github.com/filecoin-project/go-fee/hpkekw"
)

// RecipientUnwrapper holds the keys [Decrypt] and [DecryptRange] may use to
// recover a content-encryption key (CEK) from an envelope's recipients. Build
// one per key with [NewECDHESUnwrapper], [NewA256KWUnwrapper] or
// [NewHPKEUnwrapper], and combine several with [MultiUnwrapper]. (When the CEK
// is supplied out of band rather than carried in the envelope, use
// [DecryptWithCEK] and no unwrapper.)
//
// Recipients are tried in envelope order, and each against the keys that may
// hold it, until one unwraps:
//
//   - A key is only tried against a recipient of its own key-wrap algorithm.
//   - A recipient with a kid is tried first with the keys whose kid equals it,
//     then with the keys that have none. A key with a different kid is never
//     tried.
//   - A recipient without a kid is tried with every key, in the order given.
//
// A wrong key is not an error: the next candidate is tried. For A256KW and
// ECDH-ES+A256KW a wrong key fails the key-wrap integrity check; for HPKE it
// fails the AEAD open. At most [MaxUnwrapAttempts] unwraps are attempted per
// call.
//
// RecipientUnwrapper is a sealed interface: the only implementations are the
// ones constructed by [NewECDHESUnwrapper], [NewA256KWUnwrapper],
// [NewHPKEUnwrapper] and [MultiUnwrapper], mirroring the wrap side.
type RecipientUnwrapper interface {
	// keys returns the keys this unwrapper holds, in try order.
	keys() []unwrapKey
}

// unwrapKey is one key a [RecipientUnwrapper] holds.
type unwrapKey interface {
	// keyID returns the kid the key is known by, or nil if it has none.
	keyID() []byte
	// alg returns the key-wrap algorithm the key recovers CEKs for.
	alg() int64
	// unwrap recovers the CEK from a recipient of the key's algorithm. A wrong
	// key fails with an error wrapping errKeyMismatch.
	unwrap(r *cose.Recipient) ([]byte, error)
}

// errKeyMismatch marks an unwrap failure that means "not this key": the
// recipient is well formed but was wrapped to a different key. recoverCEK
// moves on to the next candidate on it, and stops on any other error. An
// A256KW or ECDH-ES+A256KW mismatch also wraps aeskw.ErrIntegrity; an HPKE
// mismatch wraps hpkekw.ErrOpen.
var errKeyMismatch = errors.New("fee: recipient was wrapped to a different key")

// keyMismatch marks err as a key mismatch when it wraps one of the
// sub-package errors that mean the key was wrong.
func keyMismatch(err error) error {
	if errors.Is(err, aeskw.ErrIntegrity) || errors.Is(err, hpkekw.ErrOpen) {
		return fmt.Errorf("%w: %w", errKeyMismatch, err)
	}
	return err
}

// MaxUnwrapAttempts bounds how many recipient unwraps one [Decrypt] or
// [DecryptRange] call attempts before failing with [ErrUnwrapAttemptLimit], so
// an envelope with many kid-less recipients cannot make a decryptor holding
// many keys do unbounded work. It matches the Synapse SDK's default.
const MaxUnwrapAttempts = 64

// ecdhESUnwrapper recovers a CEK wrapped with ECDH-ES+A256KW using an X25519
// private key.
type ecdhESUnwrapper struct {
	kid  []byte
	priv *ecdh.PrivateKey
}

// NewECDHESUnwrapper returns a [RecipientUnwrapper] that recovers a CEK wrapped
// to the X25519 public key matching priv. kid is the recipient key id — the
// same value passed to [NewECDHESRecipient] — or nil for a key without one,
// which is tried against every ECDH-ES+A256KW recipient. priv must be an X25519
// key.
func NewECDHESUnwrapper(kid []byte, priv *ecdh.PrivateKey) RecipientUnwrapper {
	return &ecdhESUnwrapper{kid: kid, priv: priv}
}

func (u *ecdhESUnwrapper) keys() []unwrapKey { return []unwrapKey{u} }
func (u *ecdhESUnwrapper) keyID() []byte     { return u.kid }
func (u *ecdhESUnwrapper) alg() int64        { return cose.AlgECDHESA256KW }

func (u *ecdhESUnwrapper) unwrap(r *cose.Recipient) ([]byte, error) {
	ephPub, err := ephemeralX25519(r.Headers.Unprotected)
	if err != nil {
		return nil, err
	}
	// The protected header is an input to the key derivation (RFC 9053 §5.2), and
	// ProtectedBytes hands back the bytes as they arrived on the wire, so a
	// sender whose encoder differs from ours still unwraps.
	protected, err := r.Headers.ProtectedBytes()
	if err != nil {
		return nil, fmt.Errorf("%w: ECDH-ES recipient protected header: %v", ErrMalformedEnvelope, err)
	}
	cek, err := ecdhkw.Unwrap(u.priv, &ecdhkw.Wrapped{
		EphemeralPublicKey: ephPub,
		WrappedCEK:         r.Ciphertext,
	}, protected)
	if err != nil {
		return nil, fmt.Errorf("fee: ECDH-ES+A256KW unwrap: %w", keyMismatch(err))
	}
	return cek, nil
}

// ephemeralX25519 extracts the sender's ephemeral X25519 public key from a
// recipient's ephemeral-key header. The ephemeral key is a self-describing
// COSE_Key map (see the coseKey* constants in recipient.go): its kty must be OKP
// and its crv X25519, and the public key travels in the x parameter (label -2).
// A missing header, a non-COSE_Key value, a mismatched key type or curve, or an
// invalid point is reported as [ErrMalformedEnvelope].
func ephemeralX25519(unprotected cose.Header) (*ecdh.PublicKey, error) {
	raw, ok := unprotected.Get(cose.HeaderLabelEphemeralKey)
	if !ok {
		return nil, fmt.Errorf("%w: ECDH-ES recipient missing ephemeral key", ErrMalformedEnvelope)
	}
	key, ok := raw.(map[any]any)
	if !ok {
		return nil, fmt.Errorf("%w: ECDH-ES ephemeral key is not a COSE_Key map", ErrMalformedEnvelope)
	}
	if kty, ok := key[coseKeyLabelKty].(int64); !ok || kty != coseKeyTypeOKP {
		return nil, fmt.Errorf("%w: ECDH-ES ephemeral key type is not OKP", ErrMalformedEnvelope)
	}
	if crv, ok := key[coseKeyLabelCrv].(int64); !ok || crv != coseKeyCurveX25519 {
		return nil, fmt.Errorf("%w: ECDH-ES ephemeral key curve is not X25519", ErrMalformedEnvelope)
	}
	x, ok := key[coseKeyLabelXCoord].([]byte)
	if !ok {
		return nil, fmt.Errorf("%w: ECDH-ES ephemeral key missing x coordinate", ErrMalformedEnvelope)
	}
	pub, err := ecdh.X25519().NewPublicKey(x)
	if err != nil {
		return nil, fmt.Errorf("%w: ECDH-ES ephemeral key: %v", ErrMalformedEnvelope, err)
	}
	return pub, nil
}

// a256kwUnwrapper recovers a CEK wrapped with A256KW under a symmetric KEK.
type a256kwUnwrapper struct {
	kid []byte
	kek []byte
}

// NewA256KWUnwrapper returns a [RecipientUnwrapper] that recovers a CEK wrapped
// under kek with A256KW. kid is the recipient key id — the same value passed to
// [NewA256KWRecipient] — or nil for a key without one, which is tried against
// every A256KW recipient. kek must be the 32-byte KEK the CEK was wrapped
// under.
func NewA256KWUnwrapper(kid, kek []byte) RecipientUnwrapper {
	return &a256kwUnwrapper{kid: kid, kek: kek}
}

func (u *a256kwUnwrapper) keys() []unwrapKey { return []unwrapKey{u} }
func (u *a256kwUnwrapper) keyID() []byte     { return u.kid }
func (u *a256kwUnwrapper) alg() int64        { return cose.AlgA256KW }

func (u *a256kwUnwrapper) unwrap(r *cose.Recipient) ([]byte, error) {
	cek, err := aeskw.Unwrap(u.kek, r.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("fee: A256KW unwrap: %w", keyMismatch(err))
	}
	return cek, nil
}

// hpkeUnwrapper recovers a CEK wrapped with HPKE using an MLKEM1024-P384
// private key.
type hpkeUnwrapper struct {
	kid  []byte
	priv hpke.PrivateKey
}

// NewHPKEUnwrapper returns a [RecipientUnwrapper] that recovers a CEK wrapped
// by [NewHPKERecipient] to the public key of priv. kid is the recipient key id
// — the same value passed to [NewHPKERecipient] — or nil for a key without
// one, which is tried against every HPKE recipient. priv must be an
// MLKEM1024-P384 key (KEM id 0x0051), for example one rebuilt with
// hpke.NewHybridPrivateKey from its ML-KEM-1024 seed and P-384 scalar.
func NewHPKEUnwrapper(kid []byte, priv hpke.PrivateKey) RecipientUnwrapper {
	return &hpkeUnwrapper{kid: kid, priv: priv}
}

func (u *hpkeUnwrapper) keys() []unwrapKey { return []unwrapKey{u} }
func (u *hpkeUnwrapper) keyID() []byte     { return u.kid }
func (u *hpkeUnwrapper) alg() int64        { return algHPKEMLKEM1024P384 }

func (u *hpkeUnwrapper) unwrap(r *cose.Recipient) ([]byte, error) {
	enc, ok := r.Headers.Unprotected.Bytes(labelHPKEEnc)
	if !ok {
		return nil, fmt.Errorf("%w: HPKE recipient missing encapsulated key", ErrMalformedEnvelope)
	}
	// The protected header is part of the HPKE info, taken from the wire as
	// received, so a sender whose encoder differs from ours still unwraps.
	protected, err := r.Headers.ProtectedBytes()
	if err != nil {
		return nil, fmt.Errorf("%w: HPKE recipient protected header: %v", ErrMalformedEnvelope, err)
	}
	// validateRecipient has accepted the recipient, and Decrypt has checked
	// that the body algorithm is chunked AES-256-GCM-STREAM, the next layer.
	cek, err := hpkekw.Unwrap(u.priv, enc, r.Ciphertext, protected, algChunkedAES256GCMStream)
	if err != nil {
		if errors.Is(err, hpkekw.ErrMalformedEnc) {
			return nil, fmt.Errorf("%w: HPKE recipient: %v", ErrMalformedEnvelope, err)
		}
		return nil, fmt.Errorf("fee: HPKE unwrap: %w", keyMismatch(err))
	}
	return cek, nil
}

// multiUnwrapper holds the keys of several unwrappers.
type multiUnwrapper []unwrapKey

// MultiUnwrapper returns a [RecipientUnwrapper] holding the keys of every
// unwrapper given, tried in that order, so one decrypt can use any of a
// caller's keys. It is how a caller holding several keys decrypts an envelope
// whose recipients carry no kid: [Decrypt] consumes its reader, so trying each
// key in a separate call is not possible.
func MultiUnwrapper(unwrappers ...RecipientUnwrapper) RecipientUnwrapper {
	var m multiUnwrapper
	for _, u := range unwrappers {
		if u == nil {
			// An entry that cannot be used makes the whole unwrapper unusable,
			// so Decrypt reports ErrNilUnwrapper rather than silently skipping it.
			return nil
		}
		m = append(m, u.keys()...)
	}
	if len(m) == 0 {
		return nil
	}
	return m
}

func (m multiUnwrapper) keys() []unwrapKey { return m }

// recoverCEK recovers the CEK from an envelope's recipients with the keys u
// holds, in the order [RecipientUnwrapper] documents. A wrong key (an error
// wrapping errKeyMismatch) moves on to the next candidate; any other unwrap
// failure is returned at once. If no candidate unwraps it returns
// [ErrNoMatchingRecipient], wrapping the last key-mismatch failure if there was
// one, and [ErrUnwrapAttemptLimit] once [MaxUnwrapAttempts] unwraps have
// failed. The recipients must already have passed [validateRecipients].
func recoverCEK(recipients []*cose.Recipient, u RecipientUnwrapper) ([]byte, error) {
	keys := u.keys()
	attempts := 0
	var lastErr error
	for _, r := range recipients {
		alg, ok := recipientAlg(r)
		if !ok {
			continue // a text algorithm, which no key here handles
		}
		kid, hasKID := recipientKID(r)
		for _, k := range candidateKeys(keys, alg, kid, hasKID) {
			if attempts == MaxUnwrapAttempts {
				return nil, ErrUnwrapAttemptLimit
			}
			attempts++
			cek, err := k.unwrap(r)
			if err == nil {
				return cek, nil
			}
			if !errors.Is(err, errKeyMismatch) {
				return nil, err
			}
			lastErr = err
		}
	}
	if lastErr != nil {
		return nil, fmt.Errorf("%w: %w", ErrNoMatchingRecipient, lastErr)
	}
	return nil, ErrNoMatchingRecipient
}

// candidateKeys returns the keys to try against one recipient, in try order:
// for a recipient with a kid, the keys with an equal kid and then the keys with
// none; for a recipient without one, every key. Only keys of the recipient's
// algorithm are candidates. An empty kid on a key counts as none.
func candidateKeys(keys []unwrapKey, alg int64, kid []byte, hasKID bool) []unwrapKey {
	var exact, wildcard []unwrapKey
	for _, k := range keys {
		switch {
		case k.alg() != alg:
		case !hasKID || len(k.keyID()) == 0:
			wildcard = append(wildcard, k)
		case bytes.Equal(k.keyID(), kid):
			exact = append(exact, k)
		}
	}
	return append(exact, wildcard...)
}

// recipientUnderstoodLabels are the recipient header parameters a recipient
// may list as critical: alg and kid. crit itself would be circular, and the
// ECDH-ES ephemeral key is read only from the unprotected header, where crit
// cannot name it.
var recipientUnderstoodLabels = map[int64]bool{
	cose.HeaderLabelAlg: true, cose.HeaderLabelKID: true,
}

// hpkeWrappedSize is the wire length of an HPKE-wrapped CEK: the 32-byte key
// plus the 16-byte AES-256-GCM tag.
const hpkeWrappedSize = aesstream.KeySize + hpkekw.Overhead

// a256kwWrappedSize is the wire length of an A256KW-wrapped CEK: the 32-byte key
// plus RFC 3394's 8-byte integrity block. ECDH-ES+A256KW wraps with A256KW too,
// so it applies to both recipient algorithms.
const a256kwWrappedSize = aesstream.KeySize + 8

// validateRecipients checks the structure of every recipient in an envelope,
// before any is selected or unwrapped, so an envelope with a malformed
// recipient is refused whichever recipient, if any, the caller would use. See
// [validateRecipient] for the rules.
func validateRecipients(recipients []*cose.Recipient) error {
	for i, r := range recipients {
		if err := validateRecipient(r); err != nil {
			return fmt.Errorf("recipient %d: %w", i, err)
		}
	}
	return nil
}

// validateRecipient checks one recipient. Its ciphertext is a byte string. In
// its headers, crit is processed (only alg and kid may be named), no label
// appears in both buckets, every integer is within ±(2^53 - 1), kid, wherever
// it is, is a byte string, and alg is
// present, as an integer or a text string. For the algorithms FEE profiles it
// also checks placement and size. An A256KW recipient's protected header is
// empty (RFC 9053 §6.2.1), so its alg is unprotected. An ECDH-ES+A256KW
// recipient's alg is protected, since those bytes feed its key derivation, and
// it carries a valid X25519 ephemeral key. Both wrap the CEK to exactly 40
// bytes. An HPKE recipient's alg and kid are protected, since those bytes feed
// its key schedule; its encapsulated key is an unprotected byte string of
// exactly 1665 bytes with a valid P-384 part; it carries no psk_id; and its
// wrapped CEK is 48 bytes. A recipient that passes can fail to unwrap only by
// being wrapped under a different key.
func validateRecipient(r *cose.Recipient) error {
	// COSE allows a null recipient ciphertext, but every FEE recipient carries
	// a wrapped key, so it must be a byte string whatever the algorithm. cose
	// decodes null as a nil slice and an empty byte string as an empty one.
	if r.Ciphertext == nil {
		return fmt.Errorf("%w: recipient ciphertext is null, want a byte string", ErrMalformedEnvelope)
	}
	h := r.Headers
	if err := checkCrit(h, recipientUnderstoodLabels); err != nil {
		return err
	}
	if err := checkDisjoint(h); err != nil {
		return err
	}
	if err := checkSafeIntegers(h.Protected, "recipient protected"); err != nil {
		return err
	}
	if err := checkSafeIntegers(h.Unprotected, "recipient unprotected"); err != nil {
		return err
	}
	for _, m := range []cose.Header{h.Protected, h.Unprotected} {
		if v, ok := m.Get(cose.HeaderLabelKID); ok {
			if _, ok := v.([]byte); !ok {
				return fmt.Errorf("%w: kid is not a byte string", ErrMalformedEnvelope)
			}
		}
	}

	algProtected := h.Protected.Has(cose.HeaderLabelAlg)
	algHeader := h.Unprotected
	if algProtected {
		algHeader = h.Protected
	}
	alg, ok := algHeader.Get(cose.HeaderLabelAlg)
	if !ok {
		return fmt.Errorf("%w: recipient names no algorithm", ErrMalformedEnvelope)
	}
	switch alg.(type) {
	case int64, string:
	default:
		return fmt.Errorf("%w: recipient algorithm is neither an integer nor a text string", ErrMalformedEnvelope)
	}

	switch alg {
	case cose.AlgA256KW:
		if prot, err := h.ProtectedBytes(); err != nil || len(prot) != 0 {
			return fmt.Errorf("%w: A256KW recipient protected header must be empty", ErrMalformedEnvelope)
		}
		if len(r.Ciphertext) != a256kwWrappedSize {
			return fmt.Errorf("%w: A256KW wrapped key is %d bytes, want %d", ErrMalformedEnvelope, len(r.Ciphertext), a256kwWrappedSize)
		}
	case cose.AlgECDHESA256KW:
		if !algProtected {
			return fmt.Errorf("%w: ECDH-ES+A256KW recipient algorithm must be protected", ErrMalformedEnvelope)
		}
		if _, err := ephemeralX25519(h.Unprotected); err != nil {
			return err
		}
		if len(r.Ciphertext) != a256kwWrappedSize {
			return fmt.Errorf("%w: ECDH-ES+A256KW wrapped key is %d bytes, want %d", ErrMalformedEnvelope, len(r.Ciphertext), a256kwWrappedSize)
		}
	case algHPKEMLKEM1024P384:
		if err := validateHPKERecipient(r, algProtected); err != nil {
			return err
		}
	}
	return nil
}

// validateHPKERecipient applies the HPKE rules [validateRecipient] lists.
func validateHPKERecipient(r *cose.Recipient, algProtected bool) error {
	h := r.Headers
	if !algProtected {
		return fmt.Errorf("%w: HPKE recipient algorithm must be protected", ErrMalformedEnvelope)
	}
	if h.Unprotected.Has(cose.HeaderLabelKID) {
		return fmt.Errorf("%w: HPKE recipient kid must be protected", ErrMalformedEnvelope)
	}
	if h.Protected.Has(labelHPKEEnc) {
		return fmt.Errorf("%w: HPKE encapsulated key must be unprotected", ErrMalformedEnvelope)
	}
	if h.Protected.Has(labelHPKEPSKID) || h.Unprotected.Has(labelHPKEPSKID) {
		return fmt.Errorf("%w: HPKE recipient carries a psk_id; FEE uses base mode only", ErrMalformedEnvelope)
	}
	v, ok := h.Unprotected.Get(labelHPKEEnc)
	if !ok {
		return fmt.Errorf("%w: HPKE recipient missing encapsulated key", ErrMalformedEnvelope)
	}
	enc, ok := v.([]byte)
	if !ok {
		return fmt.Errorf("%w: HPKE encapsulated key is not a byte string", ErrMalformedEnvelope)
	}
	if err := hpkekw.CheckEnc(enc); err != nil {
		return fmt.Errorf("%w: HPKE recipient: %v", ErrMalformedEnvelope, err)
	}
	if len(r.Ciphertext) != hpkeWrappedSize {
		return fmt.Errorf("%w: HPKE wrapped key is %d bytes, want %d", ErrMalformedEnvelope, len(r.Ciphertext), hpkeWrappedSize)
	}
	return nil
}

// recipientAlg returns the key-wrap algorithm of a recipient that
// [validateRecipient] has accepted, from whichever bucket carries it. It
// reports false for a text algorithm, which no unwrapper here handles.
func recipientAlg(r *cose.Recipient) (int64, bool) {
	h := r.Headers.Unprotected
	if r.Headers.Protected.Has(cose.HeaderLabelAlg) {
		h = r.Headers.Protected
	}
	return h.Int(cose.HeaderLabelAlg)
}

// recipientKID returns a recipient's kid, read from the protected header first
// and then the unprotected one. [validateRecipient] guarantees it is in at
// most one of them.
func recipientKID(r *cose.Recipient) ([]byte, bool) {
	if kid, ok := r.Headers.Protected.Bytes(cose.HeaderLabelKID); ok {
		return kid, true
	}
	return r.Headers.Unprotected.Bytes(cose.HeaderLabelKID)
}
