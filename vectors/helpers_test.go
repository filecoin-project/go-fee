package vectors

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/filecoin-project/go-fee/aeskw"
	"github.com/filecoin-project/go-fee/aesstream"
	"github.com/filecoin-project/go-fee/cose"
	"github.com/filecoin-project/go-fee/ecdhkw"
	"github.com/filecoin-project/go-fee/hpkekw"
)

// FEE wire constants, per FRC-0120. The FEE-specific labels live here (the
// caller), not in the FEE-agnostic cose package.
const (
	// feeTyp is the COSE protected "typ" (label 16) that pins the envelope
	// profile.
	feeTyp = "application/vnd.filecoin-encryption+cose"

	// algChunkedStream is the private-use COSE algorithm id for the chunked
	// AES-256-GCM-STREAM body cipher.
	algChunkedStream = int64(-65793)

	// labelChunkSize and labelPlaintextLength are the protected header labels
	// carrying the STREAM geometry: the chunk size (required) at the
	// algorithm-scoped label -1, and the exact plaintext length (optional) at a
	// private-use label.
	labelChunkSize       = int64(-1)
	labelPlaintextLength = int64(-65789)

	// labelAppMetadata is the protected header label carrying application
	// metadata, a string-keyed map (optional).
	labelAppMetadata = int64(-65792)

	// algHPKE is the private-use COSE algorithm id for the HPKE-10-KE
	// (MLKEM1024-P384, SHAKE256, AES-256-GCM) Key Encryption recipient,
	// and labelHPKEEnc the unprotected label of its encapsulated key.
	algHPKE      = int64(-65794)
	labelHPKEEnc = int64(-4)

	// vectorChunkSize is the plaintext chunk size used by the Go-produced
	// fixtures. aesstream requires >= 4 KiB (MinChunkSize); the reference
	// accepts any size and reads the effective size from the envelope, so this
	// is the smallest value that interoperates and keeps multi-chunk fixtures
	// small.
	vectorChunkSize = aesstream.MinChunkSize // 4 KiB
)

// --- deterministic, NON-SECRET test key material -------------------------
//
// All key material is derived from fixed labels so the fixtures are
// reproducible and self-describing. None of it is secret; it exists only to
// pin cross-implementation vectors, exactly as the issue requires.

func deriveBytes(label string, n int) []byte {
	sum := sha256.Sum256([]byte(label))
	if n > len(sum) {
		panic("vectors: derive length exceeds 32")
	}
	return sum[:n]
}

// testCEK derives the content-encryption key for one fixture. The label
// includes the fixture name (as the TS side's fil-473-fee-cek-ts-v1 does) so no
// two fixtures share a CEK: several are single-chunk, so a shared CEK would give
// them identical chunk-0 nonces (baseNonce ‖ 0 ‖ lastFlag) over different
// plaintexts — AES-GCM key+nonce reuse. Harmless for public fixtures, but not a
// pattern to enshrine in reference vectors.
func testCEK(fixture string) []byte { return deriveBytes("fil-473-fee-cek-go-v1/"+fixture, 32) }

func testBaseNonce() []byte { return deriveBytes("fil-473-fee-base-nonce-v1", aesstream.BaseNonceSize) }
func testA256KWKEK() []byte { return deriveBytes("fil-473-fee-region-kek-v1", 32) }

// testTenantKey returns the fixed X25519 recipient key pair used by the
// ECDH-ES+A256KW recipient. The scalar is derived from a label; X25519 clamps
// it internally.
func testTenantKey() (*ecdh.PrivateKey, error) {
	return ecdh.X25519().NewPrivateKey(deriveBytes("fil-473-fee-tenant-x25519-v1", 32))
}

const a256kwKid = "region-key-1"

// testHPKEKey returns the fixed MLKEM1024-P384 recipient key, in the
// component form a key custodian stores: the 64-byte ML-KEM-1024 seed (d || z,
// FIPS 203) and the 48-byte P-384 scalar. It is the pinned tenant wrap-key
// vector other implementations test against: seed bytes 0x00..0x3f and scalar
// 7. Its public key hashes (SHA-256) to hpkeTestPubSHA256 and its kid is
// hpkeKid.
func testHPKEKey() (priv hpke.PrivateKey, seed, scalar []byte, err error) {
	seed = make([]byte, mlkem.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	scalar = make([]byte, 48)
	scalar[47] = 7
	priv, err = hpkeKeyFromComponents(seed, scalar)
	return priv, seed, scalar, err
}

// hpkeKeyFromComponents rebuilds an MLKEM1024-P384 private key from its
// ML-KEM-1024 seed and P-384 scalar.
func hpkeKeyFromComponents(seed, scalar []byte) (hpke.PrivateKey, error) {
	dk, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		return nil, err
	}
	ec, err := ecdh.P384().NewPrivateKey(scalar)
	if err != nil {
		return nil, err
	}
	return hpke.NewHybridPrivateKey(dk, ec)
}

const (
	hpkeKid           = "zQmeHyz2rJJc5PUS2kAwQPuucQcgKivQMBQgwAonfSh6Vqa"
	hpkeTestPubSHA256 = "5c2f2f79a3bbef9fa3f7d8d3379d09e54dff56bb423994a01fc45314bdfc7fa4"
)

// --- envelope composition (inlined; mirrors what a fee.Encrypt would do) ---

// chunkCountFor reports how many STREAM chunks a plaintext of nPlain bytes
// occupies at the given chunk size, matching the reference: max(1, ceil(n/c)).
// Empty input is one (empty) final chunk.
func chunkCountFor(nPlain, chunkSize int) int {
	if nPlain == 0 {
		return 1
	}
	return (nPlain + chunkSize - 1) / chunkSize
}

// composeFEE seals plaintext into a FEE blob (envelope || ciphertext) using the
// chunked AES-256-GCM-STREAM body cipher. recipients==nil yields a COSE_Encrypt0
// (tag 16); a non-empty recipients slice yields a COSE_Encrypt (tag 96). The
// body AAD is the envelope's own Enc_structure, so its context tracks the form
// (recipient presence) with no separate selection. A non-nil appMetadata is
// written to the protected header.
func composeFEE(plaintext, cek, baseNonce []byte, chunkSize int, recipients []*cose.Recipient, appMetadata map[string]any) ([]byte, int, error) {
	chunkCount := chunkCountFor(len(plaintext), chunkSize)
	headers := cose.Headers{
		Protected: cose.Header{}.
			Set(cose.HeaderLabelAlg, algChunkedStream).
			Set(cose.HeaderLabelType, feeTyp).
			Set(cose.HeaderLabelIV, baseNonce).
			Set(labelChunkSize, int64(chunkSize)).
			Set(labelPlaintextLength, int64(len(plaintext))),
		Unprotected: cose.Header{},
	}
	if appMetadata != nil {
		headers.Protected.Set(labelAppMetadata, appMetadata)
	}

	// Recipient presence selects the form: nil/empty -> COSE_Encrypt0 (tag 16),
	// non-empty -> COSE_Encrypt (tag 96).
	env := &cose.Envelope{Headers: headers, Recipients: recipients}

	aad, err := env.EncStructure(nil)
	if err != nil {
		return nil, 0, fmt.Errorf("enc_structure: %w", err)
	}

	var body bytes.Buffer
	w, err := aesstream.NewWriter(&body, aesstream.Config{Key: cek, BaseNonce: baseNonce, AAD: aad, ChunkSize: chunkSize})
	if err != nil {
		return nil, 0, fmt.Errorf("new writer: %w", err)
	}
	if _, err := w.Write(plaintext); err != nil {
		return nil, 0, fmt.Errorf("write body: %w", err)
	}
	if err := w.Close(); err != nil {
		return nil, 0, fmt.Errorf("close body: %w", err)
	}

	envBytes, err := env.Encode()
	if err != nil {
		return nil, 0, fmt.Errorf("encode envelope: %w", err)
	}

	blob := make([]byte, 0, len(envBytes)+body.Len())
	blob = append(blob, envBytes...)
	blob = append(blob, body.Bytes()...)
	return blob, chunkCount, nil
}

// ecdhESRecipient wraps cek to the fixed tenant X25519 key via ECDH-ES+A256KW
// and returns the COSE_Recipient entry (alg -31, kid = tenant public key, the
// fresh ephemeral key in the ephemeral-key header, wrapped CEK as ciphertext).
func ecdhESRecipient(cek []byte) (*cose.Recipient, error) {
	priv, err := testTenantKey()
	if err != nil {
		return nil, err
	}
	protected := cose.Header{}.Set(cose.HeaderLabelAlg, cose.AlgECDHESA256KW)
	protectedBytes, err := cose.Headers{Protected: protected}.ProtectedBytes()
	if err != nil {
		return nil, err
	}
	w, err := ecdhkw.Wrap(priv.PublicKey(), cek, protectedBytes)
	if err != nil {
		return nil, err
	}
	return &cose.Recipient{
		Headers: cose.Headers{
			Protected: protected,
			Unprotected: cose.Header{}.
				Set(cose.HeaderLabelKID, priv.PublicKey().Bytes()).
				Set(cose.HeaderLabelEphemeralKey, map[any]any{
					int64(1):  int64(1), // kty: OKP
					int64(-1): int64(4), // crv: X25519
					int64(-2): w.EphemeralPublicKey.Bytes(),
				}),
		},
		Ciphertext: w.WrappedCEK,
	}, nil
}

// hpkeRecipient wraps cek to the fixed MLKEM1024-P384 key in COSE-HPKE Key
// Encryption mode and returns the COSE_Recipient entry: alg -65794 and the kid
// protected, the encapsulated key unprotected at -4, the 48-byte wrapped CEK
// as ciphertext.
func hpkeRecipient(cek []byte) (*cose.Recipient, error) {
	priv, _, _, err := testHPKEKey()
	if err != nil {
		return nil, err
	}
	protected := cose.Header{}.
		Set(cose.HeaderLabelAlg, algHPKE).
		Set(cose.HeaderLabelKID, []byte(hpkeKid))
	protectedBytes, err := cose.Headers{Protected: protected}.ProtectedBytes()
	if err != nil {
		return nil, err
	}
	enc, ct, err := hpkekw.Wrap(priv.PublicKey(), cek, protectedBytes, algChunkedStream)
	if err != nil {
		return nil, err
	}
	return &cose.Recipient{
		Headers: cose.Headers{
			Protected:   protected,
			Unprotected: cose.Header{}.Set(labelHPKEEnc, enc),
		},
		Ciphertext: ct,
	}, nil
}

// a256kwRecipient wraps cek under the fixed region KEK via A256KW and returns
// the COSE_Recipient entry (alg -5, kid if non-empty, wrapped CEK as
// ciphertext). An empty kid leaves the label out.
func a256kwRecipient(cek []byte, kid string) (*cose.Recipient, error) {
	wrapped, err := aeskw.Wrap(testA256KWKEK(), cek)
	if err != nil {
		return nil, err
	}
	// RFC 9053 §6.2.1: the protected header MUST be empty, so alg is unprotected.
	unprotected := cose.Header{}.Set(cose.HeaderLabelAlg, cose.AlgA256KW)
	if kid != "" {
		unprotected.Set(cose.HeaderLabelKID, []byte(kid))
	}
	return &cose.Recipient{
		Headers:    cose.Headers{Unprotected: unprotected},
		Ciphertext: wrapped,
	}, nil
}

// --- envelope parsing + body decryption (Go consuming any FEE blob) --------

// parsedFEE is what decodeFEE recovers from a blob: the header pair, the
// detached ciphertext, the resolved geometry, and the body AAD (the decoded
// envelope's Enc_structure, whose context already matches the form). recipients
// is nil for a recipient-less (tag 16) envelope.
type parsedFEE struct {
	headers    cose.Headers
	recipients []*cose.Recipient
	ciphertext []byte
	baseNonce  []byte
	chunkSize  int
	aad        []byte
}

// decodeFEE parses a FEE blob (tag 16 or tag 96), enforcing the FEE typ, and
// returns the header pair, recipients (nil for tag 16), detached ciphertext and
// STREAM geometry. A single cose.Decode dispatches on the tag.
func decodeFEE(blob []byte) (*parsedFEE, error) {
	env, rest, err := cose.Decode(blob, cose.WithExpectedType(feeTyp))
	if err != nil {
		return nil, err
	}
	out := &parsedFEE{headers: env.Headers, recipients: env.Recipients, ciphertext: rest}
	if out.aad, err = env.EncStructure(nil); err != nil {
		return nil, fmt.Errorf("enc_structure: %w", err)
	}

	for _, label := range []int64{cose.HeaderLabelAlg, cose.HeaderLabelType, cose.HeaderLabelIV, labelChunkSize, labelPlaintextLength} {
		if out.headers.Unprotected.Has(label) {
			return nil, fmt.Errorf("header %d must be protected", label)
		}
	}
	alg, ok := out.headers.Protected.Int(cose.HeaderLabelAlg)
	if !ok || alg != algChunkedStream {
		return nil, fmt.Errorf("unexpected body algorithm %d (want %d)", alg, algChunkedStream)
	}
	iv, ok := out.headers.Protected.Bytes(cose.HeaderLabelIV)
	if !ok {
		return nil, fmt.Errorf("missing iv (base nonce)")
	}
	out.baseNonce = iv
	cs, ok := out.headers.Protected.Int(labelChunkSize)
	if !ok {
		return nil, fmt.Errorf("missing chunk size")
	}
	out.chunkSize = int(cs)
	if n, ok := out.headers.Protected.Int(labelPlaintextLength); ok {
		got, err := aesstream.DecryptedSize(int64(len(out.ciphertext)), out.chunkSize)
		if err != nil {
			return nil, err
		}
		if got != n {
			return nil, fmt.Errorf("declared plaintext length %d, ciphertext holds %d", n, got)
		}
	}
	return out, nil
}

// decryptFEE decodes a FEE blob and decrypts its body with the given CEK,
// exactly as the reference does (the CEK is supplied directly; recipients are
// not consulted). It returns the recovered plaintext.
func decryptFEE(blob, cek []byte) ([]byte, error) {
	p, err := decodeFEE(blob)
	if err != nil {
		return nil, err
	}
	r, err := aesstream.NewReader(bytes.NewReader(p.ciphertext), aesstream.Config{
		Key: cek, BaseNonce: p.baseNonce, AAD: p.aad, ChunkSize: p.chunkSize,
	})
	if err != nil {
		return nil, fmt.Errorf("new reader: %w", err)
	}
	return io.ReadAll(r)
}

// --- fixture on-disk format ------------------------------------------------

type recipientMeta struct {
	Algorithm           int64  `json:"algorithm"`
	Kind                string `json:"kind"`              // "ecdh-es-a256kw" | "a256kw" | "hpke-mlkem1024p384"
	KidHex              string `json:"kid_hex,omitempty"` // empty: the recipient has no kid
	TenantX25519PrivHex string `json:"tenant_x25519_priv_hex,omitempty"`
	A256KWKEKHex        string `json:"a256kw_kek_hex,omitempty"`
	// The MLKEM1024-P384 recipient key in component form, and the SHA-256 of
	// its 1665-byte public key.
	MLKEM1024SeedHex string `json:"mlkem1024_seed_hex,omitempty"`
	P384ScalarHex    string `json:"p384_scalar_hex,omitempty"`
	HPKEPubSHA256Hex string `json:"hpke_public_key_sha256_hex,omitempty"`
}

// vectorMeta is the JSON sidecar committed next to each fixture. The TS driver
// (fee/vectors/ts) writes and reads the same shape, so field names must stay in
// sync with driver.ts.
type vectorMeta struct {
	Name         string          `json:"name"`
	Producer     string          `json:"producer"` // "go" | "ts"
	Description  string          `json:"description"`
	Tag          uint64          `json:"tag"`
	Algorithm    int64           `json:"algorithm"`
	Typ          string          `json:"typ"`
	ChunkSize    int             `json:"chunk_size"`
	ChunkCount   int             `json:"chunk_count"`
	CEKHex       string          `json:"cek_hex"`
	BaseNonceHex string          `json:"base_nonce_hex,omitempty"`
	Recipients   []recipientMeta `json:"recipients,omitempty"`
	// AppMetadata is the application metadata the protected header carries,
	// as JSON; absent when the envelope has none.
	AppMetadata json.RawMessage `json:"app_metadata,omitempty"`
}

// vectorAppMetadata is the application metadata the app-metadata fixtures
// carry. driver.ts holds the same value.
func vectorAppMetadata() map[string]any {
	return map[string]any{
		"salt":   "5f1c9a0be2d74c33a8f06b12d9e4c7a1",
		"v":      int64(2),
		"scope":  map[string]any{"group": "team/a", "tags": []any{"x", "y"}},
		"sealed": true,
		"note":   nil,
	}
}

// jsonMetadata returns decoded application metadata in a form encoding/json
// marshals: every map keyed by strings.
func jsonMetadata(v any) (any, error) {
	switch x := v.(type) {
	case map[any]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			key, ok := k.(string)
			if !ok {
				return nil, fmt.Errorf("metadata key %v is not a string", k)
			}
			j, err := jsonMetadata(e)
			if err != nil {
				return nil, err
			}
			out[key] = j
		}
		return out, nil
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			j, err := jsonMetadata(e)
			if err != nil {
				return nil, err
			}
			out[i] = j
		}
		return out, nil
	}
	return v, nil
}

const testdataDir = "testdata"

// fixture bundles a loaded vector.
type fixture struct {
	dir       string
	meta      vectorMeta
	blob      []byte
	plaintext []byte
}

// loadFixtures reads every testdata/<name>/ directory holding a meta.json.
func loadFixtures() ([]fixture, error) {
	entries, err := os.ReadDir(testdataDir)
	if err != nil {
		return nil, err
	}
	var out []fixture
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dir := filepath.Join(testdataDir, e.Name())
		metaBytes, err := os.ReadFile(filepath.Join(dir, "meta.json"))
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		var m vectorMeta
		if err := json.Unmarshal(metaBytes, &m); err != nil {
			return nil, fmt.Errorf("%s/meta.json: %w", dir, err)
		}
		blob, err := os.ReadFile(filepath.Join(dir, "blob.bin"))
		if err != nil {
			return nil, err
		}
		plain, err := os.ReadFile(filepath.Join(dir, "plaintext.bin"))
		if err != nil {
			return nil, err
		}
		out = append(out, fixture{dir: dir, meta: m, blob: blob, plaintext: plain})
	}
	return out, nil
}

// writeFixture writes a fixture directory (blob.bin, plaintext.bin, meta.json).
func writeFixture(name string, m vectorMeta, blob, plaintext []byte) error {
	dir := filepath.Join(testdataDir, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "blob.bin"), blob, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "plaintext.bin"), plaintext, 0o644); err != nil {
		return err
	}
	metaBytes, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	metaBytes = append(metaBytes, '\n')
	return os.WriteFile(filepath.Join(dir, "meta.json"), metaBytes, 0o644)
}

func hexEncode(b []byte) string { return hex.EncodeToString(b) }
