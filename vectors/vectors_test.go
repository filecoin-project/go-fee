package vectors

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
	"testing/cryptotest"

	"github.com/filecoin-project/go-fee"
	"github.com/filecoin-project/go-fee/aeskw"
	"github.com/filecoin-project/go-fee/aesstream"
	"github.com/filecoin-project/go-fee/cose"
	"github.com/filecoin-project/go-fee/ecdhkw"
	"github.com/filecoin-project/go-fee/hpkekw"
	"github.com/stretchr/testify/require"
)

// coreVectors names the fixtures that cover the three acceptance criteria. The
// suite fails if any is missing, so a dropped fixture can't silently reduce
// coverage. The producer records which side sealed the blob:
//
//	single-chunk-go   AC1: Go seals a single-chunk file; the TS reference decrypts it.
//	multi-chunk-ts    AC2: the TS reference seals a multi-chunk file; Go decrypts it.
//	multi-recipient-go AC3: Go seals a multi-recipient envelope; the TS reference
//	                   parses each recipient and decrypts the body from the CEK.
//	empty-file-go     Go seals an empty file; the TS reference decrypts it.
//	empty-file-ts     the TS reference seals an empty file; Go decrypts it.
//	kidless-recipient-go Go seals an envelope whose A256KW recipient has no
//	                   kid; the TS reference unwraps it by trying its key.
//	kidless-recipient-ts the TS reference seals the same; fee.Decrypt unwraps it.
//	hpke-recipient-go  Go seals an envelope with an HPKE (MLKEM1024-P384) and an
//	                   A256KW recipient; the TS reference, which has no HPKE,
//	                   skips the first and unwraps the second. Go unwraps the
//	                   HPKE recipient with the pinned key, which fixes the
//	                   MLKEM1024-P384 construction across Go releases.
//	app-metadata-go   Go seals an envelope with application metadata in its
//	                   protected header; the TS reference reads the metadata.
//	app-metadata-ts   the TS reference seals the same; Go reads the metadata.
//
// The empty file is its own framing case in both directions: it encodes as one
// empty final chunk, so the whole body is a bare 16-byte tag.
var coreVectors = map[string]string{
	"single-chunk-go":      "go",
	"multi-chunk-ts":       "ts",
	"multi-recipient-go":   "go",
	"empty-file-go":        "go",
	"empty-file-ts":        "ts",
	"kidless-recipient-go": "go",
	"kidless-recipient-ts": "ts",
	"hpke-recipient-go":    "go",
	"app-metadata-go":      "go",
	"app-metadata-ts":      "ts",
}

// TestVectors verifies that this Go implementation decrypts every committed
// fixture — whichever side produced it — and, for multi-recipient envelopes,
// that each recipient's CEK really unwraps to the shared CEK. It is
// deterministic: it only reads fixed files and runs deterministic decrypt/unwrap.
func TestVectors(t *testing.T) {
	fixtures, err := loadFixtures()
	require.NoError(t, err)
	require.NotEmpty(t, fixtures, "no fixtures found; run FEE_VECTORS_REGEN=1 go test -run TestGenerate and pull-synapse-fee.sh")

	seen := map[string]string{}
	for _, f := range fixtures {
		f := f
		t.Run(f.meta.Name, func(t *testing.T) {
			seen[f.meta.Name] = f.meta.Producer

			// The fixture must declare the FEE profile we reconciled to.
			require.Equal(t, feeTyp, f.meta.Typ, "envelope typ")
			require.Equal(t, algChunkedStream, f.meta.Algorithm, "body algorithm")

			tag, err := cose.PeekTag(f.blob)
			require.NoError(t, err)
			require.Equal(t, f.meta.Tag, tag, "declared vs actual COSE tag")

			cek, err := hex.DecodeString(f.meta.CEKHex)
			require.NoError(t, err)

			// AC core: Go decrypts the blob from the shared CEK, exactly as the
			// reference's decrypt(blob, cek) does.
			got, err := decryptFEE(f.blob, cek)
			require.NoError(t, err, "decrypt body")
			require.Equal(t, f.plaintext, got, "recovered plaintext")

			// Framing: one tag per chunk, and an empty plaintext still costs
			// one (empty) chunk — the case a naive STREAM crib gets wrong.
			p, err := decodeFEE(f.blob)
			require.NoError(t, err)
			require.Equal(t,
				aesstream.EncryptedSize(int64(len(f.plaintext)), p.chunkSize),
				int64(len(p.ciphertext)), "ciphertext framing")

			// Application metadata is in the protected header exactly when the
			// fixture declares it, and is what the fixture declares.
			metadata, ok := p.headers.Protected.Get(labelAppMetadata)
			require.Equal(t, f.meta.AppMetadata != nil, ok, "app_metadata present")
			if ok {
				v, err := jsonMetadata(metadata)
				require.NoError(t, err)
				got, err := json.Marshal(v)
				require.NoError(t, err)
				require.JSONEq(t, string(f.meta.AppMetadata), string(got), "app_metadata")

				fields, err := fee.AppMetadata(bytes.NewReader(f.blob), int64(len(f.blob)))
				require.NoError(t, err)
				decoded := make(map[any]any, len(fields))
				for key, value := range fields {
					decoded[key] = value
				}
				require.Equal(t, metadata, decoded, "fee.AppMetadata")
			}

			// The fee package reads the fixture too, so it cannot drift from
			// the wire format these helpers pin.
			r, err := fee.DecryptWithCEK(bytes.NewReader(f.blob), cek)
			require.NoError(t, err, "fee.DecryptWithCEK")
			viaFee, err := io.ReadAll(r)
			require.NoError(t, err, "fee.DecryptWithCEK")
			require.Equal(t, f.plaintext, viaFee, "fee.DecryptWithCEK plaintext")

			// Determinism: a second decrypt yields the same bytes.
			again, err := decryptFEE(f.blob, cek)
			require.NoError(t, err)
			require.Equal(t, got, again)

			if f.meta.Tag == cose.TagCOSEEncrypt {
				verifyRecipients(t, f, cek)
			} else {
				require.Empty(t, f.meta.Recipients, "tag-16 envelope must have no recipients")
			}
		})
	}

	for name, producer := range coreVectors {
		require.Equalf(t, producer, seen[name],
			"missing/mismatched core fixture %q (have %q); regenerate Go fixtures and run pull-synapse-fee.sh", name, seen[name])
	}
}

// verifyRecipients decodes the tag-96 envelope and, for each declared
// recipient, actually unwraps the CEK on the Go side and checks it equals the
// shared CEK — the assertion the reference cannot make (it has no unwrap code).
func verifyRecipients(t *testing.T, f fixture, cek []byte) {
	t.Helper()
	p, err := decodeFEE(f.blob)
	require.NoError(t, err)
	require.Len(t, p.recipients, len(f.meta.Recipients), "recipient count meta vs envelope")

	byAlg := map[int64]*cose.Recipient{}
	for _, r := range p.recipients {
		// alg is protected for ECDH-ES+A256KW and unprotected for A256KW,
		// whose protected header must be empty (RFC 9053 §6.2.1).
		alg, ok := r.Headers.Protected.Int(cose.HeaderLabelAlg)
		if !ok {
			alg, ok = r.Headers.Unprotected.Int(cose.HeaderLabelAlg)
		}
		require.True(t, ok, "recipient algorithm present")
		if alg == cose.AlgA256KW {
			prot, err := r.Headers.ProtectedBytes()
			require.NoError(t, err)
			require.Empty(t, prot, "A256KW recipient protected header is empty")
		}
		byAlg[alg] = r
	}

	for _, rm := range f.meta.Recipients {
		r := byAlg[rm.Algorithm]
		require.NotNilf(t, r, "envelope missing recipient alg %d", rm.Algorithm)

		// The kid binds the descriptor to its key; a recipient without one
		// carries no kid label at all. HPKE protects its kid, since the
		// protected header feeds its key schedule; the others leave it
		// unprotected.
		kidBucket, otherBucket := r.Headers.Unprotected, r.Headers.Protected
		if rm.Kind == "hpke-mlkem1024p384" {
			kidBucket, otherBucket = otherBucket, kidBucket
		}
		kid, ok := kidBucket.Bytes(cose.HeaderLabelKID)
		require.Equal(t, rm.KidHex != "", ok, "recipient kid present")
		require.Equal(t, rm.KidHex, hex.EncodeToString(kid), "recipient kid")
		require.False(t, otherBucket.Has(cose.HeaderLabelKID), "kid in the other bucket")

		switch rm.Kind {
		case "ecdh-es-a256kw":
			require.Equal(t, cose.AlgECDHESA256KW, rm.Algorithm)
			priv := mustX25519Priv(t, rm.TenantX25519PrivHex)
			ephPub := ephemeralPub(t, r)
			// The recipient's protected header is an input to the key derivation
			// (RFC 9053 §5.2), taken from the wire as received.
			protected, err := r.Headers.ProtectedBytes()
			require.NoError(t, err, "recipient protected header")
			unwrapped, err := ecdhkw.Unwrap(priv, &ecdhkw.Wrapped{
				EphemeralPublicKey: ephPub,
				WrappedCEK:         r.Ciphertext,
			}, protected)
			require.NoError(t, err, "ECDH-ES+A256KW unwrap")
			require.Equal(t, cek, unwrapped, "unwrapped CEK matches shared CEK")

			// Wrong key must fail rather than return garbage.
			wrongPriv, err := ecdh.X25519().GenerateKey(zeroReader{})
			require.NoError(t, err)
			_, err = ecdhkw.Unwrap(wrongPriv, &ecdhkw.Wrapped{EphemeralPublicKey: ephPub, WrappedCEK: r.Ciphertext}, protected)
			require.Error(t, err, "unwrap with wrong key must fail")

		case "a256kw":
			require.Equal(t, cose.AlgA256KW, rm.Algorithm)
			kek, err := hex.DecodeString(rm.A256KWKEKHex)
			require.NoError(t, err)
			unwrapped, err := aeskw.Unwrap(kek, r.Ciphertext)
			require.NoError(t, err, "A256KW unwrap")
			require.Equal(t, cek, unwrapped, "unwrapped CEK matches shared CEK")

			// fee.Decrypt finds the recipient by its kid, or, without one, by
			// trying the key; a key without a kid is tried either way.
			for _, kid := range [][]byte{kid, nil} {
				pr, err := fee.Decrypt(bytes.NewReader(f.blob), fee.NewA256KWUnwrapper(kid, kek))
				require.NoError(t, err, "fee.Decrypt, unwrapper kid %x", kid)
				got, err := io.ReadAll(pr)
				require.NoError(t, err, "fee.Decrypt, unwrapper kid %x", kid)
				require.Equal(t, f.plaintext, got, "fee.Decrypt plaintext, unwrapper kid %x", kid)
			}

		case "hpke-mlkem1024p384":
			require.Equal(t, algHPKE, rm.Algorithm)
			seed, err := hex.DecodeString(rm.MLKEM1024SeedHex)
			require.NoError(t, err)
			scalar, err := hex.DecodeString(rm.P384ScalarHex)
			require.NoError(t, err)
			priv, err := hpkeKeyFromComponents(seed, scalar)
			require.NoError(t, err)
			pubSum := sha256.Sum256(priv.PublicKey().Bytes())
			require.Equal(t, rm.HPKEPubSHA256Hex, hex.EncodeToString(pubSum[:]), "public key")

			enc, ok := r.Headers.Unprotected.Bytes(labelHPKEEnc)
			require.True(t, ok, "encapsulated key present")
			protected, err := r.Headers.ProtectedBytes()
			require.NoError(t, err, "recipient protected header")
			unwrapped, err := hpkekw.Unwrap(priv, enc, r.Ciphertext, protected, algChunkedStream)
			require.NoError(t, err, "HPKE unwrap")
			require.Equal(t, cek, unwrapped, "unwrapped CEK matches shared CEK")

			for _, kid := range [][]byte{kid, nil} {
				pr, err := fee.Decrypt(bytes.NewReader(f.blob), fee.NewHPKEUnwrapper(kid, priv))
				require.NoError(t, err, "fee.Decrypt, unwrapper kid %x", kid)
				got, err := io.ReadAll(pr)
				require.NoError(t, err, "fee.Decrypt, unwrapper kid %x", kid)
				require.Equal(t, f.plaintext, got, "fee.Decrypt plaintext, unwrapper kid %x", kid)
			}

		default:
			t.Fatalf("unknown recipient kind %q", rm.Kind)
		}
	}
}

func ephemeralPub(t *testing.T, r *cose.Recipient) *ecdh.PublicKey {
	t.Helper()
	v, ok := r.Headers.Unprotected.Get(cose.HeaderLabelEphemeralKey)
	require.True(t, ok, "ephemeral key header present")
	ek, ok := v.(map[any]any)
	require.True(t, ok, "ephemeral key is a COSE_Key map")
	x, ok := ek[int64(-2)].([]byte)
	require.True(t, ok, "ephemeral key x coordinate present")
	pub, err := ecdh.X25519().NewPublicKey(x)
	require.NoError(t, err)
	return pub
}

func mustX25519Priv(t *testing.T, h string) *ecdh.PrivateKey {
	t.Helper()
	raw, err := hex.DecodeString(h)
	require.NoError(t, err)
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	require.NoError(t, err)
	return priv
}

// zeroReader is a deterministic non-random source used only to mint a throwaway
// "wrong" key for the negative unwrap check.
type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0x2b
	}
	return len(p), nil
}

// TestGenerate (re)writes the Go-produced fixtures. It is guarded by
// FEE_VECTORS_REGEN so a normal `go test` never rewrites checked-in files. The
// TS-produced fixtures come from pull-synapse-fee.sh, not from here.
//
//	FEE_VECTORS_REGEN=1 GOWORK=off go test ./fee/vectors -run TestGenerate -v
func TestGenerate(t *testing.T) {
	if os.Getenv("FEE_VECTORS_REGEN") == "" {
		t.Skip("set FEE_VECTORS_REGEN=1 to regenerate the Go-produced fixtures")
	}

	// AC1 — single-chunk file sealed in Go (tag 16), for the reference to decrypt.
	genGoBody(t, "single-chunk-go",
		"AC1: single-chunk file encrypted in Go; decrypts in filecoin-encryption-envelope (TS).",
		[]byte("FEE cross-impl vector FIL-473: single chunk, sealed in Go, opened in TS.\n"))

	// A Go-sealed multi-chunk file too (tag 16), so the reference is exercised
	// across a chunk boundary in the Go->TS direction as well.
	genGoBody(t, "multi-chunk-go",
		"Multi-chunk file encrypted in Go (spans several STREAM chunks); decrypts in filecoin-encryption-envelope (TS).",
		bytes.Repeat([]byte("multi-chunk-go/FIL-473 "), 700)) // ~15 KiB > chunk size

	// An empty file sealed in Go (tag 16): one empty final chunk, so the body is
	// a bare 16-byte tag. The framing edge case the reference must agree on.
	genGoBody(t, "empty-file-go",
		"Empty plaintext encrypted in Go (one empty final chunk, tag-only body); decrypts in filecoin-encryption-envelope (TS).",
		[]byte{})

	// A plaintext that is an exact multiple of the chunk size, where the final
	// chunk is full rather than short. Both implementations declare ceil(len /
	// chunkSize) chunks here, so the fixture pins that the boundary agrees
	// on the wire: a producer that instead appended an empty final chunk would
	// declare one more, and a decoder must not derive the count from the
	// plaintext length.
	genGoBody(t, "exact-multiple-go",
		"Plaintext of exactly 3 chunks (full final chunk) encrypted in Go; decrypts in filecoin-encryption-envelope (TS).",
		bytes.Repeat([]byte{0x5a}, 3*vectorChunkSize))

	// AC3 — multi-recipient envelope sealed in Go (tag 96) with a real
	// ECDH-ES+A256KW (X25519) recipient and a real A256KW recipient.
	genGoMultiRecipient(t, "multi-recipient-go",
		"AC3: multi-recipient envelope (ECDH-ES+A256KW/X25519 and A256KW) encrypted in Go; filecoin-encryption-envelope decrypts the body from the CEK and unwraps the A256KW recipient.",
		[]byte("FEE cross-impl vector FIL-473: multi-recipient envelope, two wrapped CEKs.\n"))

	// An A256KW recipient without a kid (tag 96): the FIP makes kid optional,
	// so a decryptor finds the recipient by trying its key.
	genGoKidlessRecipient(t, "kidless-recipient-go",
		"A256KW recipient without a kid, encrypted in Go; filecoin-encryption-envelope unwraps it by trying its key.",
		[]byte("FEE cross-impl vector: an A256KW recipient with no kid.\n"))

	// An HPKE recipient beside an A256KW one (tag 96). HPKE encapsulation is
	// randomised, so a fixed seed keeps the regenerated blob identical.
	t.Run("hpke-recipient-go", func(t *testing.T) {
		cryptotest.SetGlobalRandom(t, 0x0051)
		genGoHPKERecipient(t, "hpke-recipient-go",
			"HPKE-10-KE (MLKEM1024-P384, SHAKE256, AES-256-GCM) recipient with the pinned key, then an A256KW recipient, encrypted in Go; filecoin-encryption-envelope skips the HPKE recipient and unwraps the A256KW one.",
			[]byte("FEE cross-impl vector: a hybrid post-quantum HPKE recipient beside an A256KW one.\n"))
	})

	// Application metadata in the protected header (tag 16).
	genGoAppMetadata(t, "app-metadata-go",
		"Application metadata in the protected header, encrypted in Go; filecoin-encryption-envelope (TS) reads it and decrypts.",
		[]byte("FEE cross-impl vector: application metadata in the protected header.\n"))
}

func genGoAppMetadata(t *testing.T, name, desc string, plaintext []byte) {
	t.Helper()
	cek, baseNonce := testCEK(name), testBaseNonce()
	blob, chunkCount, err := composeFEE(plaintext, cek, baseNonce, vectorChunkSize, nil, vectorAppMetadata())
	require.NoError(t, err)
	metadata, err := json.Marshal(vectorAppMetadata())
	require.NoError(t, err)
	m := vectorMeta{
		Name: name, Producer: "go", Description: desc,
		Tag: cose.TagCOSEEncrypt0, Algorithm: algChunkedStream, Typ: feeTyp,
		ChunkSize: vectorChunkSize, ChunkCount: chunkCount,
		CEKHex: hexEncode(cek), BaseNonceHex: hexEncode(baseNonce),
		AppMetadata: metadata,
	}
	require.NoError(t, writeFixture(name, m, blob, plaintext))

	got, err := decryptFEE(blob, cek)
	require.NoError(t, err)
	require.Equal(t, plaintext, got)
	t.Logf("wrote %s (%d bytes, application metadata)", name, len(blob))
}

// TestAppMetadataOptionMatchesVector ties fee.WithAppMetadata to the
// app-metadata-go fixture, which is composed from the primitives: the option
// writes the metadata that fixture carries.
func TestAppMetadataOptionMatchesVector(t *testing.T) {
	blob, err := os.ReadFile(filepath.Join(testdataDir, "app-metadata-go", "blob.bin"))
	require.NoError(t, err)
	fixture, err := decodeFEE(blob)
	require.NoError(t, err)
	want, ok := fixture.headers.Protected.Get(labelAppMetadata)
	require.True(t, ok, "fixture carries app_metadata")

	r, _, err := fee.EncryptWithCEK(bytes.NewReader(nil), testCEK("app-metadata-option"), nil,
		fee.WithAppMetadata(vectorAppMetadata()))
	require.NoError(t, err)
	sealed, err := io.ReadAll(r)
	require.NoError(t, err)
	require.NoError(t, r.Close())
	written, err := decodeFEE(sealed)
	require.NoError(t, err)
	got, ok := written.headers.Protected.Get(labelAppMetadata)
	require.True(t, ok, "option writes app_metadata")
	require.Equal(t, want, got)
}

func genGoHPKERecipient(t *testing.T, name, desc string, plaintext []byte) {
	t.Helper()
	cek, baseNonce := testCEK(name), testBaseNonce()
	hpkeR, err := hpkeRecipient(cek)
	require.NoError(t, err)
	a256R, err := a256kwRecipient(cek, a256kwKid)
	require.NoError(t, err)

	blob, chunkCount, err := composeFEE(plaintext, cek, baseNonce, vectorChunkSize, []*cose.Recipient{hpkeR, a256R}, nil)
	require.NoError(t, err)

	priv, seed, scalar, err := testHPKEKey()
	require.NoError(t, err)
	pubSum := sha256.Sum256(priv.PublicKey().Bytes())
	require.Equal(t, hpkeTestPubSHA256, hexEncode(pubSum[:]), "pinned public key")

	m := vectorMeta{
		Name: name, Producer: "go", Description: desc,
		Tag: cose.TagCOSEEncrypt, Algorithm: algChunkedStream, Typ: feeTyp,
		ChunkSize: vectorChunkSize, ChunkCount: chunkCount,
		CEKHex: hexEncode(cek), BaseNonceHex: hexEncode(baseNonce),
		Recipients: []recipientMeta{
			{
				Algorithm: algHPKE, Kind: "hpke-mlkem1024p384",
				KidHex:           hexEncode([]byte(hpkeKid)),
				MLKEM1024SeedHex: hexEncode(seed),
				P384ScalarHex:    hexEncode(scalar),
				HPKEPubSHA256Hex: hexEncode(pubSum[:]),
			},
			{
				Algorithm: cose.AlgA256KW, Kind: "a256kw",
				KidHex:       hexEncode([]byte(a256kwKid)),
				A256KWKEKHex: hexEncode(testA256KWKEK()),
			},
		},
	}
	require.NoError(t, writeFixture(name, m, blob, plaintext))

	got, err := decryptFEE(blob, cek)
	require.NoError(t, err)
	require.Equal(t, plaintext, got)
	t.Logf("wrote %s (%d bytes, HPKE + A256KW recipients)", name, len(blob))
}

func genGoBody(t *testing.T, name, desc string, plaintext []byte) {
	t.Helper()
	cek, baseNonce := testCEK(name), testBaseNonce()
	blob, chunkCount, err := composeFEE(plaintext, cek, baseNonce, vectorChunkSize, nil, nil)
	require.NoError(t, err)
	m := vectorMeta{
		Name: name, Producer: "go", Description: desc,
		Tag: cose.TagCOSEEncrypt0, Algorithm: algChunkedStream, Typ: feeTyp,
		ChunkSize: vectorChunkSize, ChunkCount: chunkCount,
		CEKHex: hexEncode(cek), BaseNonceHex: hexEncode(baseNonce),
	}
	require.NoError(t, writeFixture(name, m, blob, plaintext))
	// Self-check: it decrypts under our own reader.
	got, err := decryptFEE(blob, cek)
	require.NoError(t, err)
	require.Equal(t, plaintext, got)
	t.Logf("wrote %s (%d bytes, %d chunk(s))", name, len(blob), chunkCount)
}

func genGoMultiRecipient(t *testing.T, name, desc string, plaintext []byte) {
	t.Helper()
	cek, baseNonce := testCEK(name), testBaseNonce()
	ecdhR, err := ecdhESRecipient(cek)
	require.NoError(t, err)
	a256R, err := a256kwRecipient(cek, a256kwKid)
	require.NoError(t, err)

	blob, chunkCount, err := composeFEE(plaintext, cek, baseNonce, vectorChunkSize, []*cose.Recipient{ecdhR, a256R}, nil)
	require.NoError(t, err)

	tenantPriv, err := testTenantKey()
	require.NoError(t, err)

	m := vectorMeta{
		Name: name, Producer: "go", Description: desc,
		Tag: cose.TagCOSEEncrypt, Algorithm: algChunkedStream, Typ: feeTyp,
		ChunkSize: vectorChunkSize, ChunkCount: chunkCount,
		CEKHex: hexEncode(cek), BaseNonceHex: hexEncode(baseNonce),
		Recipients: []recipientMeta{
			{
				Algorithm: cose.AlgECDHESA256KW, Kind: "ecdh-es-a256kw",
				KidHex:              hexEncode(tenantPriv.PublicKey().Bytes()),
				TenantX25519PrivHex: hexEncode(tenantPriv.Bytes()),
			},
			{
				Algorithm: cose.AlgA256KW, Kind: "a256kw",
				KidHex:       hexEncode([]byte(a256kwKid)),
				A256KWKEKHex: hexEncode(testA256KWKEK()),
			},
		},
	}
	require.NoError(t, writeFixture(name, m, blob, plaintext))

	got, err := decryptFEE(blob, cek)
	require.NoError(t, err)
	require.Equal(t, plaintext, got)
	t.Logf("wrote %s (%d bytes, %d recipients)", name, len(blob), len(m.Recipients))
}

func genGoKidlessRecipient(t *testing.T, name, desc string, plaintext []byte) {
	t.Helper()
	cek, baseNonce := testCEK(name), testBaseNonce()
	r, err := a256kwRecipient(cek, "")
	require.NoError(t, err)

	blob, chunkCount, err := composeFEE(plaintext, cek, baseNonce, vectorChunkSize, []*cose.Recipient{r}, nil)
	require.NoError(t, err)

	m := vectorMeta{
		Name: name, Producer: "go", Description: desc,
		Tag: cose.TagCOSEEncrypt, Algorithm: algChunkedStream, Typ: feeTyp,
		ChunkSize: vectorChunkSize, ChunkCount: chunkCount,
		CEKHex: hexEncode(cek), BaseNonceHex: hexEncode(baseNonce),
		Recipients: []recipientMeta{{
			Algorithm: cose.AlgA256KW, Kind: "a256kw",
			A256KWKEKHex: hexEncode(testA256KWKEK()),
		}},
	}
	require.NoError(t, writeFixture(name, m, blob, plaintext))

	got, err := decryptFEE(blob, cek)
	require.NoError(t, err)
	require.Equal(t, plaintext, got)
	t.Logf("wrote %s (%d bytes, kid-less A256KW recipient)", name, len(blob))
}
