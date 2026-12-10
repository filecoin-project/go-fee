// Package hpkekw wraps a content-encryption key (CEK) to a recipient's HPKE
// (RFC 9180) public key, following the Key Encryption mode of COSE-HPKE
// (draft-ietf-cose-hpke-27 §3.3). FEE uses it for a hybrid post-quantum
// recipient with one fixed suite, HPKE-10-KE of draft-ietf-cose-hpke-pq-pqt-01:
//
//   - KEM MLKEM1024-P384 (0x0051, draft-ietf-hpke-pq): ML-KEM-1024 combined
//     with ECDH over P-384, so the wrap holds as long as either half does.
//   - KDF SHAKE256 (0x0011, draft-ietf-hpke-pq), a one-stage KDF.
//   - AEAD AES-256-GCM (0x0002).
//   - Base mode (no PSK, no sender authentication). COSE-HPKE
//     (draft-ietf-cose-hpke-27 §3) allows PSK mode with this algorithm; base
//     mode only is FEE's choice.
//
// The HPKE info is the COSE-HPKE Recipient_structure, in RFC 8949 core
// deterministic CBOR:
//
//	Recipient_structure = [ "HPKE Recipient", next_layer_alg : int,
//	                        recipient_protected_header : bstr,
//	                        recipient_extra_info : bstr ]
//
// next_layer_alg is the algorithm of the layer the CEK protects (for FEE, the
// body algorithm), recipient_protected_header is the recipient's serialized
// protected header exactly as on the wire, and recipient_extra_info is empty.
// The HPKE aad is empty. Binding the protected header into info means a
// change to the recipient's alg or kid makes the unwrap fail.
//
// The package does no COSE header handling of its own: the caller places the
// encapsulated key and the ciphertext in the COSE_recipient.
package hpkekw

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

// KEMID is the HPKE KEM identifier of MLKEM1024-P384, the only KEM [Wrap]
// and [Unwrap] accept.
const KEMID uint16 = 0x0051

// EncSize is the length of an MLKEM1024-P384 encapsulated key: an ML-KEM-1024
// ciphertext (1568 bytes) followed by an uncompressed P-384 point (97 bytes).
const EncSize = mlkem.CiphertextSize1024 + p384PointSize

// p384PointSize is the length of an uncompressed P-384 point: 0x04 || x || y.
const p384PointSize = 1 + 2*48

// Overhead is how many bytes the AEAD adds to the CEK: the AES-256-GCM tag.
// A 32-byte CEK wraps to 48 bytes.
const Overhead = 16

// recipientContext is the first element of the Recipient_structure
// (draft-ietf-cose-hpke-27 §3.3.1).
const recipientContext = "HPKE Recipient"

var (
	// ErrOpen means the wrapped CEK did not decrypt. With a well-formed
	// encapsulated key this is what a wrong private key produces: ML-KEM
	// decapsulation rejects implicitly, so the mismatch surfaces as an AEAD
	// failure. A tampered ciphertext, protected header or next-layer algorithm
	// fails the same way.
	ErrOpen = errors.New("hpkekw: wrapped key did not decrypt")
	// ErrMalformedEnc means the encapsulated key has the wrong length or its
	// P-384 part is not a valid point. No private key can open it.
	ErrMalformedEnc = errors.New("hpkekw: malformed encapsulated key")
)

// suite is an HPKE ciphersuite minus the KEM, which comes from the key.
type suite struct {
	kdf  hpke.KDF
	aead hpke.AEAD
}

// feeSuite is the suite FEE fixes for MLKEM1024-P384 recipients: with the
// KEM, it is HPKE-10-KE (draft-ietf-cose-hpke-pq-pqt-01 §3.3).
var feeSuite = suite{kdf: hpke.SHAKE256(), aead: hpke.AES256GCM()}

// encMode is RFC 8949 core deterministic encoding, the encoding COSE-HPKE
// requires for the Recipient_structure.
var encMode = func() cbor.EncMode {
	em, err := cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		panic(fmt.Sprintf("hpkekw: building CBOR encode mode: %v", err))
	}
	return em
}()

// CheckEnc reports whether enc is a well-formed MLKEM1024-P384 encapsulated
// key: EncSize bytes whose trailing P-384 part is a valid point. The ML-KEM
// part has no structure to check. It fails with an error wrapping
// [ErrMalformedEnc].
func CheckEnc(enc []byte) error {
	if len(enc) != EncSize {
		return fmt.Errorf("%w: %d bytes, want %d", ErrMalformedEnc, len(enc), EncSize)
	}
	if _, err := ecdh.P384().NewPublicKey(enc[mlkem.CiphertextSize1024:]); err != nil {
		return fmt.Errorf("%w: P-384 part: %v", ErrMalformedEnc, err)
	}
	return nil
}

// Wrap encrypts cek to pub, an MLKEM1024-P384 public key, and returns the
// encapsulated key (EncSize bytes) and the wrapped CEK (len(cek) + Overhead
// bytes). protected is the recipient's serialized protected header and
// nextLayerAlg the algorithm the CEK is used with; both go into the HPKE info,
// and [Unwrap] must be given the same values.
func Wrap(pub hpke.PublicKey, cek, protected []byte, nextLayerAlg int64) (enc, ct []byte, err error) {
	if pub == nil {
		return nil, nil, errors.New("hpkekw: nil public key")
	}
	if id := pub.KEM().ID(); id != KEMID {
		return nil, nil, fmt.Errorf("hpkekw: public key KEM is 0x%04x, want 0x%04x (MLKEM1024-P384)", id, KEMID)
	}
	return wrap(feeSuite, pub, cek, protected, nextLayerAlg)
}

// Unwrap recovers the CEK that [Wrap] encrypted to the public key of priv,
// an MLKEM1024-P384 private key. protected and nextLayerAlg must be the values
// the wrap was made with; protected is taken from the wire as received. A
// malformed enc fails with [ErrMalformedEnc]; a wrong key, or any tampering,
// fails with [ErrOpen].
func Unwrap(priv hpke.PrivateKey, enc, ct, protected []byte, nextLayerAlg int64) ([]byte, error) {
	if priv == nil {
		return nil, errors.New("hpkekw: nil private key")
	}
	if id := priv.KEM().ID(); id != KEMID {
		return nil, fmt.Errorf("hpkekw: private key KEM is 0x%04x, want 0x%04x (MLKEM1024-P384)", id, KEMID)
	}
	if err := CheckEnc(enc); err != nil {
		return nil, err
	}
	return unwrap(feeSuite, priv, enc, ct, protected, nextLayerAlg)
}

func wrap(s suite, pub hpke.PublicKey, cek, protected []byte, nextLayerAlg int64) (enc, ct []byte, err error) {
	if len(cek) == 0 {
		return nil, nil, errors.New("hpkekw: empty CEK")
	}
	info, err := recipientStructure(nextLayerAlg, protected)
	if err != nil {
		return nil, nil, err
	}
	enc, sender, err := hpke.NewSender(pub, s.kdf, s.aead, info)
	if err != nil {
		return nil, nil, fmt.Errorf("hpkekw: HPKE setup: %w", err)
	}
	ct, err = sender.Seal(nil, cek)
	if err != nil {
		return nil, nil, fmt.Errorf("hpkekw: HPKE seal: %w", err)
	}
	return enc, ct, nil
}

func unwrap(s suite, priv hpke.PrivateKey, enc, ct, protected []byte, nextLayerAlg int64) ([]byte, error) {
	info, err := recipientStructure(nextLayerAlg, protected)
	if err != nil {
		return nil, err
	}
	// The enc length is checked by the caller, so decapsulation fails only for
	// an encapsulated key the KEM rejects, such as an invalid curve point.
	recipient, err := hpke.NewRecipient(enc, priv, s.kdf, s.aead, info)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedEnc, err)
	}
	cek, err := recipient.Open(nil, ct)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOpen, err)
	}
	return cek, nil
}

// recipientStructure returns the HPKE info for a COSE-HPKE Key Encryption
// recipient: the deterministic CBOR encoding of the array
// "HPKE Recipient", nextLayerAlg, protected, and an empty byte string as the
// extra info (draft-ietf-cose-hpke-27 §3.3.1). A nil protected encodes as an
// empty byte string.
func recipientStructure(nextLayerAlg int64, protected []byte) ([]byte, error) {
	if protected == nil {
		protected = []byte{}
	}
	out, err := encMode.Marshal([]any{recipientContext, nextLayerAlg, protected, []byte{}})
	if err != nil {
		return nil, fmt.Errorf("hpkekw: encoding Recipient_structure: %w", err)
	}
	return out, nil
}
