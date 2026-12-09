package fee_test

import (
	"bytes"
	"crypto/hpke"
	"io"
	"testing"
	"testing/cryptotest"

	"github.com/filecoin-project/go-fee"
	"github.com/filecoin-project/go-fee/aesstream"
	"github.com/filecoin-project/go-fee/cose"
	"github.com/filecoin-project/go-fee/hpkekw"
	"github.com/stretchr/testify/require"
)

// HPKE recipient wire values (FRC-0120's HPKE section): the private-use
// algorithm, the encapsulated-key label, and the psk_id label FEE forbids.
const (
	algHPKE        = int64(-65794)
	labelHPKEEnc   = int64(-4)
	labelHPKEPSKID = int64(-5)
)

var hpkeKID = []byte("zQmeHyz2rJJc5PUS2kAwQPuucQcgKivQMBQgwAonfSh6Vqa")

// hpkeKey derives a fixed MLKEM1024-P384 key pair from a one-byte label.
func hpkeKey(t *testing.T, label byte) hpke.PrivateKey {
	t.Helper()
	priv, err := hpke.MLKEM1024P384().DeriveKeyPair(bytes.Repeat([]byte{label}, 32))
	require.NoError(t, err)
	return priv
}

// rewriteRecipient decodes blob, lets edit change its recipient i, and
// re-encodes it. Editing the protected header drops the decoded raw bytes so
// the edit is what gets encoded.
func rewriteRecipient(t *testing.T, blob []byte, i int, edit func(r *cose.Recipient)) []byte {
	t.Helper()
	env, ciphertext, err := cose.Decode(blob)
	require.NoError(t, err)
	r := env.Recipients[i]
	r.Headers.RawProtected = nil
	edit(r)
	header, err := env.Encode()
	require.NoError(t, err)
	return append(header, ciphertext...)
}

// TestRoundTripHPKE: an HPKE recipient decrypts through Decrypt and
// DecryptRange, and its wire layout is the one FRC-0120 specifies: alg and kid
// protected, the 1665-byte encapsulated key alone in the unprotected header,
// and a 48-byte wrapped CEK.
func TestRoundTripHPKE(t *testing.T) {
	cryptotest.SetGlobalRandom(t, 1)
	priv := hpkeKey(t, 1)
	plaintext := patternBytes(3*aesstream.MinChunkSize + 7)
	blob, err := encrypt(t, plaintext,
		[]fee.Recipient{fee.NewHPKERecipient(hpkeKID, priv.PublicKey())},
		fee.WithChunkSize(aesstream.MinChunkSize))
	require.NoError(t, err)

	env, _, err := cose.Decode(blob)
	require.NoError(t, err)
	require.Len(t, env.Recipients, 1)
	r := env.Recipients[0]
	require.Equal(t, cose.Header{}.Set(cose.HeaderLabelAlg, algHPKE).Set(cose.HeaderLabelKID, hpkeKID), r.Headers.Protected)
	require.Len(t, r.Headers.Unprotected, 1)
	enc, ok := r.Headers.Unprotected.Bytes(labelHPKEEnc)
	require.True(t, ok)
	require.Len(t, enc, 1665)
	require.Len(t, r.Ciphertext, 48)

	u := fee.NewHPKEUnwrapper(hpkeKID, priv)
	require.Equal(t, plaintext, decryptAll(t, blob, u))

	rr, err := fee.DecryptRange(bytes.NewReader(blob), int64(len(blob)), u, 4000, 9000)
	require.NoError(t, err)
	got, err := io.ReadAll(rr)
	require.NoError(t, err)
	require.Equal(t, plaintext[4000:9001], got)
}

// TestHPKEMixedRecipients: an envelope carrying an HPKE and an A256KW
// recipient opens with either key. With only the A256KW key the HPKE
// recipient is skipped, which is how a decryptor without HPKE support (such as
// go-fee v0.3.1 or the TypeScript reference) reads it.
func TestHPKEMixedRecipients(t *testing.T) {
	cryptotest.SetGlobalRandom(t, 2)
	priv, kek := hpkeKey(t, 1), newKEK(t)
	plaintext := patternBytes(500)
	blob, err := encrypt(t, plaintext, []fee.Recipient{
		fee.NewHPKERecipient(hpkeKID, priv.PublicKey()),
		fee.NewA256KWRecipient(a256kwKID, kek),
	})
	require.NoError(t, err)

	t.Run("HPKE key", func(t *testing.T) {
		require.Equal(t, plaintext, decryptAll(t, blob, fee.NewHPKEUnwrapper(hpkeKID, priv)))
	})
	t.Run("A256KW key only", func(t *testing.T) {
		require.Equal(t, plaintext, decryptAll(t, blob, fee.NewA256KWUnwrapper(nil, kek)))
	})
}

// TestDecryptWrongHPKEKey: a wrong HPKE key is a key mismatch, not a fatal
// error. Alone it gives ErrNoMatchingRecipient wrapping hpkekw.ErrOpen; with
// other keys or recipients available, the search continues past it.
func TestDecryptWrongHPKEKey(t *testing.T) {
	cryptotest.SetGlobalRandom(t, 3)
	right, wrong, kek := hpkeKey(t, 1), hpkeKey(t, 2), newKEK(t)
	plaintext := patternBytes(500)

	only, err := encrypt(t, plaintext, []fee.Recipient{fee.NewHPKERecipient(hpkeKID, right.PublicKey())})
	require.NoError(t, err)
	mixed, err := encrypt(t, plaintext, []fee.Recipient{
		fee.NewHPKERecipient(nil, right.PublicKey()),
		fee.NewA256KWRecipient(nil, kek),
	})
	require.NoError(t, err)

	t.Run("no other key", func(t *testing.T) {
		r, err := fee.Decrypt(bytes.NewReader(only), fee.NewHPKEUnwrapper(hpkeKID, wrong))
		require.Nil(t, r)
		require.ErrorIs(t, err, fee.ErrNoMatchingRecipient)
		require.ErrorIs(t, err, hpkekw.ErrOpen)
		require.NotErrorIs(t, err, fee.ErrMalformedEnvelope)
	})
	t.Run("later key", func(t *testing.T) {
		u := fee.MultiUnwrapper(fee.NewHPKEUnwrapper(nil, wrong), fee.NewHPKEUnwrapper(nil, right))
		require.Equal(t, plaintext, decryptAll(t, only, u))
	})
	t.Run("later recipient", func(t *testing.T) {
		u := fee.MultiUnwrapper(fee.NewHPKEUnwrapper(nil, wrong), fee.NewA256KWUnwrapper(nil, kek))
		require.Equal(t, plaintext, decryptAll(t, mixed, u))
	})
}

// TestHPKEKidMatch: an HPKE key with a different kid is never tried, even
// when it is the right key.
func TestHPKEKidMatch(t *testing.T) {
	cryptotest.SetGlobalRandom(t, 4)
	priv := hpkeKey(t, 1)
	blob, err := encrypt(t, patternBytes(100), []fee.Recipient{fee.NewHPKERecipient(hpkeKID, priv.PublicKey())})
	require.NoError(t, err)

	r, err := fee.Decrypt(bytes.NewReader(blob), fee.NewHPKEUnwrapper([]byte("other-kid"), priv))
	require.Nil(t, r)
	require.ErrorIs(t, err, fee.ErrNoMatchingRecipient)
	require.NotErrorIs(t, err, hpkekw.ErrOpen, "the key must not have been tried")
}

// TestHPKEProtectedHeaderBound: the recipient's protected header is part of
// the HPKE info, so relabelling the recipient with another kid makes the
// right key fail to open it.
func TestHPKEProtectedHeaderBound(t *testing.T) {
	cryptotest.SetGlobalRandom(t, 5)
	priv := hpkeKey(t, 1)
	blob, err := encrypt(t, patternBytes(100), []fee.Recipient{fee.NewHPKERecipient(hpkeKID, priv.PublicKey())})
	require.NoError(t, err)

	relabelled := rewriteRecipient(t, blob, 0, func(r *cose.Recipient) {
		r.Headers.Protected.Set(cose.HeaderLabelKID, []byte("forged-kid"))
	})
	r, err := fee.Decrypt(bytes.NewReader(relabelled), fee.NewHPKEUnwrapper(nil, priv))
	require.Nil(t, r)
	require.ErrorIs(t, err, fee.ErrNoMatchingRecipient)
	require.ErrorIs(t, err, hpkekw.ErrOpen)
}

// TestHPKEMalformedRecipient: an HPKE recipient that breaks a header or size
// rule fails the whole envelope as ErrMalformedEnvelope on every path: with the
// HPKE key, with only the envelope's sound A256KW key, with the CEK supplied
// out of band, and when only sizing the plaintext.
func TestHPKEMalformedRecipient(t *testing.T) {
	cryptotest.SetGlobalRandom(t, 6)
	priv, kek, cek := hpkeKey(t, 1), newKEK(t), newCEK(t)
	rc, _, err := fee.EncryptWithCEK(bytes.NewReader(patternBytes(100)), cek, []fee.Recipient{
		fee.NewHPKERecipient(hpkeKID, priv.PublicKey()),
		fee.NewA256KWRecipient(a256kwKID, kek),
	})
	require.NoError(t, err)
	blob, err := io.ReadAll(rc)
	require.NoError(t, err)
	require.NoError(t, rc.Close())
	env, _, err := cose.Decode(blob)
	require.NoError(t, err)
	enc, _ := env.Recipients[0].Headers.Unprotected.Bytes(labelHPKEEnc)

	cases := []struct {
		name string
		edit func(r *cose.Recipient)
	}{
		{"alg unprotected", func(r *cose.Recipient) {
			r.Headers.Protected = cose.Header{}.Set(cose.HeaderLabelKID, hpkeKID)
			r.Headers.Unprotected.Set(cose.HeaderLabelAlg, algHPKE)
		}},
		{"kid unprotected", func(r *cose.Recipient) {
			r.Headers.Protected = cose.Header{}.Set(cose.HeaderLabelAlg, algHPKE)
			r.Headers.Unprotected.Set(cose.HeaderLabelKID, hpkeKID)
		}},
		{"enc missing", func(r *cose.Recipient) { r.Headers.Unprotected = cose.Header{} }},
		{"enc not a byte string", func(r *cose.Recipient) { r.Headers.Unprotected.Set(labelHPKEEnc, int64(1)) }},
		{"enc short", func(r *cose.Recipient) { r.Headers.Unprotected.Set(labelHPKEEnc, enc[:len(enc)-1]) }},
		{"enc protected", func(r *cose.Recipient) {
			r.Headers.Unprotected = cose.Header{}
			r.Headers.Protected.Set(labelHPKEEnc, enc)
		}},
		{"enc P-384 point invalid", func(r *cose.Recipient) {
			bad := bytes.Clone(enc)
			bad[len(bad)-1] ^= 0x01
			r.Headers.Unprotected.Set(labelHPKEEnc, bad)
		}},
		{"ciphertext 40 bytes", func(r *cose.Recipient) { r.Ciphertext = r.Ciphertext[:40] }},
		{"psk_id present", func(r *cose.Recipient) { r.Headers.Unprotected.Set(labelHPKEPSKID, []byte("psk")) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bad := rewriteRecipient(t, blob, 0, tc.edit)
			r, err := fee.Decrypt(bytes.NewReader(bad), fee.NewHPKEUnwrapper(hpkeKID, priv))
			require.Nil(t, r)
			require.ErrorIs(t, err, fee.ErrMalformedEnvelope, "Decrypt with the HPKE key")
			_, err = fee.Decrypt(bytes.NewReader(bad), fee.NewA256KWUnwrapper(a256kwKID, kek))
			require.ErrorIs(t, err, fee.ErrMalformedEnvelope, "Decrypt with the A256KW key")
			_, err = fee.DecryptWithCEK(bytes.NewReader(bad), cek)
			require.ErrorIs(t, err, fee.ErrMalformedEnvelope, "DecryptWithCEK")
			_, err = fee.PlaintextSize(bytes.NewReader(bad), int64(len(bad)))
			require.ErrorIs(t, err, fee.ErrMalformedEnvelope, "PlaintextSize")
		})
	}
}
