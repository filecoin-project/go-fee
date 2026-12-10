package fee

import (
	"crypto/ecdh"
	"crypto/hpke"
	"errors"
	"fmt"

	"github.com/filecoin-project/go-fee/aeskw"
	"github.com/filecoin-project/go-fee/cose"
	"github.com/filecoin-project/go-fee/ecdhkw"
	"github.com/filecoin-project/go-fee/hpkekw"
)

// algHPKEMLKEM1024P384 is the COSE algorithm id of an HPKE Key Encryption
// recipient (draft-ietf-cose-hpke-27 §3.3) with the suite MLKEM1024-P384 /
// SHAKE256 / AES-256-GCM, used in base mode (see fee/hpkekw). That suite is
// HPKE-10-KE of draft-ietf-cose-hpke-pq-pqt-01 §3.3, whose identifier is
// still TBD: the draft assumes 59, pending IANA assignment. Until IANA
// assigns one, FEE uses this private-use value. Decrypt accepts only this
// value for now; once IANA assigns HPKE-10-KE, FEE writes the registered
// value and accepts both on decrypt.
const algHPKEMLKEM1024P384 int64 = -65794

// HPKE recipient header labels, ek and psk_id of draft-ietf-cose-hpke-27
// §7.3, both scoped to algHPKEMLKEM1024P384. Neither is registered yet: the
// draft assumes -4 and -5, pending IANA assignment, and FEE uses those values.
const (
	// labelHPKEEnc holds the HPKE encapsulated key, a byte string in the
	// unprotected header.
	labelHPKEEnc int64 = -4
	// labelHPKEPSKID is the draft's psk_id. FEE uses base mode only, so a
	// recipient carrying it is malformed.
	labelHPKEPSKID int64 = -5
)

// COSE_Key parameters for the X25519 ephemeral public key an ECDH-ES+A256KW
// recipient carries in its ephemeral-key header (label -1). The ephemeral key
// is a self-describing COSE_Key map — not raw bytes — so a decoder learns the
// curve from the key itself; this matches standard COSE (RFC 9052 §7,
// RFC 9053 §7.1; IANA "COSE Key Common Parameters" and "COSE Key Type
// Parameters"). The map is:
//
//	{ 1: 1 (kty: OKP), -1: 4 (crv: X25519), -2: <x, the public-key bytes> }
const (
	coseKeyLabelKty    int64 = 1  // key type (common parameter)
	coseKeyLabelCrv    int64 = -1 // curve (OKP key-type parameter)
	coseKeyLabelXCoord int64 = -2 // public key (OKP key-type parameter)

	coseKeyTypeOKP     int64 = 1 // kty value: Octet Key Pair
	coseKeyCurveX25519 int64 = 4 // crv value: X25519
)

// Recipient wraps a content-encryption key (CEK) into an in-envelope
// COSE_Recipient entry: the wrapped CEK travels in the envelope, and recovery
// unwraps it with the matching key (see [RecipientUnwrapper]). [Encrypt] calls
// it once per recipient. For the alternative where the CEK is supplied out of
// band rather than carried in the envelope, see [EncryptWithCEK] and
// [DecryptWithCEK].
//
// Recipient is a sealed interface: the only implementations are the ones
// constructed by [NewECDHESRecipient], [NewA256KWRecipient] and
// [NewHPKERecipient], so the set of key-wrap algorithms that can appear in a
// FEE envelope stays controlled.
type Recipient interface {
	// validate checks the recipient's invariants (a usable key and kid) without
	// doing any wrapping, so Encrypt can reject a malformed recipient before it
	// starts streaming the plaintext.
	validate() error
	// wrap encrypts cek for this recipient and returns the COSE_Recipient
	// entry — its key-wrap algorithm and kid (and, for a key-agreement scheme,
	// the ephemeral public key) in the headers, and the wrapped CEK as the
	// recipient ciphertext.
	wrap(cek []byte) (*cose.Recipient, error)
}

// ecdhESRecipient wraps the CEK to an X25519 public key with ECDH-ES+A256KW.
type ecdhESRecipient struct {
	pub *ecdh.PublicKey
	kid []byte
}

// NewECDHESRecipient returns a [Recipient] that wraps the CEK to pub with
// ECDH-ES+A256KW: a fresh ephemeral X25519 key agreement derives a key-encryption
// key, which A256KW-wraps the CEK. pub must be an X25519 key (the only curve the
// scheme supports). kid names the recipient key — e.g. a DID verification method
// ID; the library treats it as opaque and records it in the recipient entry so
// an [NewECDHESUnwrapper] with the same kid is matched to it. An empty kid is
// left out of the entry, and a decryptor then finds the recipient by trying
// its keys (see [RecipientUnwrapper]); pass one wherever a decryptor may hold
// more than one key.
func NewECDHESRecipient(kid []byte, pub *ecdh.PublicKey) Recipient {
	return &ecdhESRecipient{pub: pub, kid: kid}
}

func (r *ecdhESRecipient) validate() error {
	if r.pub == nil {
		return errors.New("nil ECDH-ES recipient public key")
	}
	if r.pub.Curve() != ecdh.X25519() {
		return errors.New("ECDH-ES recipient public key is not X25519")
	}
	return nil
}

func (r *ecdhESRecipient) wrap(cek []byte) (*cose.Recipient, error) {
	if err := r.validate(); err != nil {
		return nil, err
	}
	// The protected header is built before the wrap because it feeds it: RFC 9053
	// §5.2 binds the recipient's serialized protected bytes into the KDF context.
	// Encoding and derivation take the same header value so they cannot drift.
	protected := cose.Header{}.Set(cose.HeaderLabelAlg, cose.AlgECDHESA256KW)
	protectedBytes, err := cose.Headers{Protected: protected}.ProtectedBytes()
	if err != nil {
		return nil, fmt.Errorf("fee: serializing ECDH-ES recipient protected header: %w", err)
	}
	wrapped, err := ecdhkw.Wrap(r.pub, cek, protectedBytes)
	if err != nil {
		return nil, fmt.Errorf("fee: ECDH-ES+A256KW wrap: %w", err)
	}
	// The ephemeral public key rides in the ephemeral-key header as a
	// self-describing COSE_Key (kty=OKP, crv=X25519), so the unwrapper recovers
	// the curve from the key rather than out of band.
	return &cose.Recipient{
		Headers: cose.Headers{
			Protected: protected,
			Unprotected: withKID(cose.Header{}, r.kid).
				Set(cose.HeaderLabelEphemeralKey, map[any]any{
					coseKeyLabelKty:    coseKeyTypeOKP,
					coseKeyLabelCrv:    coseKeyCurveX25519,
					coseKeyLabelXCoord: wrapped.EphemeralPublicKey.Bytes(),
				}),
		},
		Ciphertext: wrapped.WrappedCEK,
	}, nil
}

// a256kwRecipient wraps the CEK under a symmetric key-encryption key (KEK) with
// A256KW (RFC 3394). Its kid, if any, is supplied by the caller and names the
// KEK.
type a256kwRecipient struct {
	kid []byte
	kek []byte
}

// NewA256KWRecipient returns a [Recipient] that wraps the CEK under kek with
// A256KW. kid names the KEK and is recorded in the recipient entry so an
// [NewA256KWUnwrapper] with the same kid is matched to it. An empty kid is left
// out of the entry, and a decryptor then finds the recipient by trying its
// keys (see [RecipientUnwrapper]); pass one wherever a decryptor may hold more
// than one key. kek must be 32 bytes: A256KW is AES-256 Key Wrap, and the recipient
// declares that algorithm, so a shorter key would misname the wrap.
//
// Where the KEK is held by an external custody service that unwraps the CEK
// itself, use [DecryptWithCEK] on recovery instead of this recipient — the CEK
// then never needs to travel in the envelope.
func NewA256KWRecipient(kid, kek []byte) Recipient {
	return &a256kwRecipient{kid: kid, kek: kek}
}

func (r *a256kwRecipient) validate() error {
	if len(r.kek) != 32 {
		return fmt.Errorf("A256KW recipient KEK must be 32 bytes, got %d", len(r.kek))
	}
	return nil
}

func (r *a256kwRecipient) wrap(cek []byte) (*cose.Recipient, error) {
	if err := r.validate(); err != nil {
		return nil, err
	}
	wrapped, err := aeskw.Wrap(r.kek, cek)
	if err != nil {
		return nil, fmt.Errorf("fee: A256KW wrap: %w", err)
	}
	// RFC 9053 §6.2.1: an AES Key Wrap recipient's protected header MUST be
	// empty (encoded as a zero-length byte string), so its algorithm rides in
	// the unprotected header.
	return &cose.Recipient{
		Headers: cose.Headers{
			Unprotected: withKID(cose.Header{}.Set(cose.HeaderLabelAlg, cose.AlgA256KW), r.kid),
		},
		Ciphertext: wrapped,
	}, nil
}

// hpkeRecipient wraps the CEK to a hybrid post-quantum HPKE public key.
type hpkeRecipient struct {
	pub hpke.PublicKey
	kid []byte
}

// NewHPKERecipient returns a [Recipient] that wraps the CEK to pub with HPKE
// in COSE-HPKE Key Encryption mode, suite HPKE-10-KE: KEM MLKEM1024-P384, KDF
// SHAKE256, AEAD AES-256-GCM. pub must be an MLKEM1024-P384 key (KEM id
// 0x0051), as built by hpke.MLKEM1024P384().NewPublicKey from its 1665-byte
// encoding. The wrap holds as long as either ML-KEM-1024 or ECDH over P-384 is
// unbroken.
//
// Unlike the other recipients, kid goes in the protected header, which the
// HPKE key schedule binds, so a recipient cannot be relabelled to another key.
// An empty kid is left out, as for the other recipients.
//
// The recipient adds about 1.7 KB to the envelope: the 1665-byte
// encapsulated key and a 48-byte wrapped CEK.
func NewHPKERecipient(kid []byte, pub hpke.PublicKey) Recipient {
	return &hpkeRecipient{pub: pub, kid: kid}
}

func (r *hpkeRecipient) validate() error {
	if r.pub == nil {
		return errors.New("nil HPKE recipient public key")
	}
	if id := r.pub.KEM().ID(); id != hpkekw.KEMID {
		return fmt.Errorf("HPKE recipient public key KEM is 0x%04x, want 0x%04x (MLKEM1024-P384)", id, hpkekw.KEMID)
	}
	return nil
}

func (r *hpkeRecipient) wrap(cek []byte) (*cose.Recipient, error) {
	if err := r.validate(); err != nil {
		return nil, err
	}
	protected := withKID(cose.Header{}.Set(cose.HeaderLabelAlg, algHPKEMLKEM1024P384), r.kid)
	protectedBytes, err := cose.Headers{Protected: protected}.ProtectedBytes()
	if err != nil {
		return nil, fmt.Errorf("fee: serializing HPKE recipient protected header: %w", err)
	}
	// The next layer is the body, and chunked AES-256-GCM-STREAM is the only
	// body algorithm FEE writes or accepts.
	enc, ct, err := hpkekw.Wrap(r.pub, cek, protectedBytes, algChunkedAES256GCMStream)
	if err != nil {
		return nil, fmt.Errorf("fee: HPKE wrap: %w", err)
	}
	return &cose.Recipient{
		Headers: cose.Headers{
			Protected:   protected,
			Unprotected: cose.Header{}.Set(labelHPKEEnc, enc),
		},
		Ciphertext: ct,
	}, nil
}

// withKID sets kid in h, unless it is empty: a recipient without a kid leaves
// the label out rather than carrying an empty byte string.
func withKID(h cose.Header, kid []byte) cose.Header {
	if len(kid) == 0 {
		return h
	}
	return h.Set(cose.HeaderLabelKID, kid)
}
