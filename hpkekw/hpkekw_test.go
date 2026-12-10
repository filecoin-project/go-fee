package hpkekw

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"testing/cryptotest"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"
)

// testProtected is the recipient protected header FEE writes for a kid "k":
// {1: -65794, 4: h'6b'}.
var testProtected = []byte{0xa2, 0x01, 0x3a, 0x00, 0x01, 0x01, 0x01, 0x04, 0x41, 0x6b}

const feeBodyAlg int64 = -65793

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

// newKey derives an MLKEM1024-P384 key pair from a one-byte label, so each
// test has fixed, distinct keys.
func newKey(t *testing.T, label byte) hpke.PrivateKey {
	t.Helper()
	priv, err := hpke.MLKEM1024P384().DeriveKeyPair(bytes.Repeat([]byte{label}, 32))
	require.NoError(t, err)
	return priv
}

// TestRecipientStructure pins the info bytes for FEE's recipient: the array
// header, the context string, -65793 as a 4-byte negative integer, the
// protected bytes and an empty extra-info string.
func TestRecipientStructure(t *testing.T) {
	info, err := recipientStructure(feeBodyAlg, testProtected)
	require.NoError(t, err)
	want := mustHex(t, "84"+"6e"+hex.EncodeToString([]byte("HPKE Recipient"))+
		"3a00010100"+"4a"+hex.EncodeToString(testProtected)+"40")
	require.Equal(t, want, info)
}

// TestWrapUnwrap: a wrap opens with the matching key, and fails with ErrOpen
// under a different key, a different protected header or a different
// next-layer algorithm, since all three feed the key schedule.
func TestWrapUnwrap(t *testing.T) {
	cryptotest.SetGlobalRandom(t, 1)
	priv := newKey(t, 1)
	cek := bytes.Repeat([]byte{0x42}, 32)

	enc, ct, err := Wrap(priv.PublicKey(), cek, testProtected, feeBodyAlg)
	require.NoError(t, err)
	require.Len(t, enc, EncSize)
	require.Len(t, ct, len(cek)+Overhead)

	got, err := Unwrap(priv, enc, ct, testProtected, feeBodyAlg)
	require.NoError(t, err)
	require.Equal(t, cek, got)

	_, err = Unwrap(newKey(t, 2), enc, ct, testProtected, feeBodyAlg)
	require.ErrorIs(t, err, ErrOpen, "wrong key")

	otherKID := bytes.Clone(testProtected)
	otherKID[len(otherKID)-1] = 'j'
	_, err = Unwrap(priv, enc, ct, otherKID, feeBodyAlg)
	require.ErrorIs(t, err, ErrOpen, "protected header changed")

	_, err = Unwrap(priv, enc, ct, testProtected, 3)
	require.ErrorIs(t, err, ErrOpen, "next-layer algorithm changed")
}

// TestKEMRestricted: Wrap and Unwrap take only MLKEM1024-P384 keys.
func TestKEMRestricted(t *testing.T) {
	x, err := hpke.DHKEM(ecdh.X25519()).DeriveKeyPair(make([]byte, 32))
	require.NoError(t, err)
	_, _, err = Wrap(x.PublicKey(), make([]byte, 32), testProtected, feeBodyAlg)
	require.ErrorContains(t, err, "KEM is 0x0020")
	_, err = Unwrap(x, make([]byte, EncSize), make([]byte, 48), testProtected, feeBodyAlg)
	require.ErrorContains(t, err, "KEM is 0x0020")
	_, _, err = Wrap(nil, make([]byte, 32), testProtected, feeBodyAlg)
	require.Error(t, err)
}

// TestCheckEnc: a short encapsulated key, or one whose P-384 part is not a
// point on the curve, is malformed, and Unwrap reports it as such rather than
// as a wrong key.
func TestCheckEnc(t *testing.T) {
	cryptotest.SetGlobalRandom(t, 2)
	priv := newKey(t, 1)
	enc, ct, err := Wrap(priv.PublicKey(), make([]byte, 32), testProtected, feeBodyAlg)
	require.NoError(t, err)
	require.NoError(t, CheckEnc(enc))

	require.ErrorIs(t, CheckEnc(enc[:EncSize-1]), ErrMalformedEnc)

	badPoint := bytes.Clone(enc)
	badPoint[len(badPoint)-1] ^= 0x01 // y no longer satisfies the curve equation
	require.ErrorIs(t, CheckEnc(badPoint), ErrMalformedEnc)
	_, err = Unwrap(priv, badPoint, ct, testProtected, feeBodyAlg)
	require.ErrorIs(t, err, ErrMalformedEnc)
	require.NotErrorIs(t, err, ErrOpen)
}

// TestCOSEHPKEDraft27Example decrypts the Key Encryption example of
// draft-ietf-cose-hpke-27 §5.2 (HPKE-0-KE: DHKEM(P-256), HKDF-SHA256,
// AES-128-GCM; kid "bob") through the same code path FEE uses, with only the
// suite swapped. It pins the Recipient_structure: the draft's bytes open only
// if info is built exactly as the draft specifies. The recovered CEK is then
// checked by decrypting the example's body.
func TestCOSEHPKEDraft27Example(t *testing.T) {
	d := mustHex(t, "b1162c568efcba91c8e4e82f66e36b45aa10bc55228cf65ecd3bb29cfb09f989")
	ecPriv, err := ecdh.P256().NewPrivateKey(d)
	require.NoError(t, err)
	require.Equal(t,
		"04"+"d832916778598ea6203af974c97b45970ac0266fc6a3b7f213ba9f8b591b9297"+
			"8d9410599a8e83d00eb46d67b34d4dac8fbd4b8b1f08864599659cee9ef09184",
		hex.EncodeToString(ecPriv.PublicKey().Bytes()), "example public key")
	priv, err := hpke.NewDHKEMPrivateKey(ecPriv)
	require.NoError(t, err)

	const (
		recipientProtected = "a201182e0443626f62" // {1: 46, 4: 'bob'}
		enc                = "0417cd85837981ddb14963061ab5fb7308988eb922f87cf6cf6ef83556f7657922c9815947e41b9bc932e48c6f1c4677d9a5506a30d694587628b5193a4cde2f3f"
		ct                 = "4b508a340e463c317f4e62fb8d08c887cac4788087ad022562d05855a50ca4a0"
		algA128GCM         = 1
	)
	draftSuite := suite{kdf: hpke.HKDFSHA256(), aead: hpke.AES128GCM()}
	cek, err := unwrap(draftSuite, priv, mustHex(t, enc), mustHex(t, ct), mustHex(t, recipientProtected), algA128GCM)
	require.NoError(t, err)
	require.Len(t, cek, 16)

	// Body: protected {1: 1}, iv h'89115f10ecc1c7fd834442cb87929bc1', AAD the
	// Enc_structure ["Encrypt", h'a10101', h''].
	block, err := aes.NewCipher(cek)
	require.NoError(t, err)
	iv := mustHex(t, "89115f10ecc1c7fd834442cb87929bc1")
	gcm, err := cipher.NewGCMWithNonceSize(block, len(iv))
	require.NoError(t, err)
	aad := mustHex(t, "83"+"67"+hex.EncodeToString([]byte("Encrypt"))+"43a10101"+"40")
	body := mustHex(t, "534db92f5366e3cadd096774a9576bb8d8867e75ea38c329ecfc7b8793c5a4ae9603e5b0b6")
	plaintext, err := gcm.Open(nil, iv, body, aad)
	require.NoError(t, err)
	// The draft's example bytes carry a trailing newline its prose omits.
	require.Equal(t, "This is the content.\n", string(plaintext))
}

// TestCOSEHPKEPQVectorA6 opens the recipient of the draft-ietf-cose-hpke-pq-pqt-01
// Appendix A.6 example, HPKE-10-KE (MLKEM1024-P384, SHAKE256, AES-256-GCM),
// with Unwrap. It pins that FEE's suite is HPKE-10-KE and that FEE builds the
// same Recipient_structure as the draft. The example carries the draft's
// assumed alg value 59 in its protected header, which Unwrap binds without
// interpreting. Only the recipient layer is checked: the example's content
// layer does not decrypt under the RFC 9052 Enc_structure.
func TestCOSEHPKEPQVectorA6(t *testing.T) {
	raw, err := os.ReadFile("testdata/cose-hpke-pq-pqt-01-a6.json")
	require.NoError(t, err)
	var v struct {
		KEMID       uint16 `json:"kem_id"`
		KDFID       uint16 `json:"kdf_id"`
		AEADID      uint16 `json:"aead_id"`
		COSEKey     string `json:"cose_key"`
		COSEEncrypt string `json:"cose_encrypt"`
	}
	require.NoError(t, json.Unmarshal(raw, &v))
	require.Equal(t, KEMID, v.KEMID)
	require.Equal(t, v.KDFID, feeSuite.kdf.ID(), "KDF")
	require.Equal(t, v.AEADID, feeSuite.aead.ID(), "AEAD")

	// COSE_Key: {1: 7, 2: kid, 3: 59, -1: pub, -2: priv (the 32-byte seed)}.
	var key struct {
		Alg  int64  `cbor:"3,keyasint"`
		Pub  []byte `cbor:"-1,keyasint"`
		Priv []byte `cbor:"-2,keyasint"`
	}
	require.NoError(t, cbor.Unmarshal(mustHex(t, v.COSEKey), &key))
	require.Equal(t, int64(59), key.Alg, "HPKE-10-KE, assumed value")
	priv, err := hpke.MLKEM1024P384().NewPrivateKey(key.Priv)
	require.NoError(t, err)
	require.Equal(t, key.Pub, priv.PublicKey().Bytes(), "public key")

	// COSE_Encrypt: 96([protected, unprotected, ciphertext, [recipient]]).
	var tag cbor.RawTag
	require.NoError(t, cbor.Unmarshal(mustHex(t, v.COSEEncrypt), &tag))
	require.Equal(t, uint64(96), tag.Number)
	var msg struct {
		_           struct{} `cbor:",toarray"`
		Protected   []byte
		Unprotected cbor.RawMessage
		Ciphertext  []byte
		Recipients  []struct {
			_           struct{} `cbor:",toarray"`
			Protected   []byte
			Unprotected struct {
				Enc []byte `cbor:"-4,keyasint"`
			}
			Ciphertext []byte
		}
	}
	require.NoError(t, cbor.Unmarshal(tag.Content, &msg))
	var content struct {
		Alg int64 `cbor:"1,keyasint"`
	}
	require.NoError(t, cbor.Unmarshal(msg.Protected, &content))
	require.Equal(t, int64(3), content.Alg, "content alg A256GCM, the next layer")
	require.Len(t, msg.Recipients, 1)
	r := msg.Recipients[0]

	cek, err := Unwrap(priv, r.Unprotected.Enc, r.Ciphertext, r.Protected, content.Alg)
	require.NoError(t, err)
	require.Len(t, cek, 32)
}
