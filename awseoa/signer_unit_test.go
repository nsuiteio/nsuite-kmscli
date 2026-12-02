package awseoa

import (
	"context"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	fakeKeyID          = "01234567-abcd-1234-9876-02468ace79bf"
	accessDeniedBody   = `{"__type":"AccessDeniedException","message":"User is not authorized"}`
	alreadyExistsBody  = `{"__type":"AlreadyExistsException","message":"An alias with the name already exists"}`
	createKeyOKBody    = `{"KeyMetadata":{"KeyId":"` + fakeKeyID + `"}}`
	createAliasOKBody  = `{}`
	kmsTargetPrefix    = "TrentService."
	kmsJSONContentType = "application/x-amz-json-1.1"
)

type fakeResponse struct {
	status int
	body   string
}

// fakeKMS は KMS API の応答を差し替える HTTP クライアント
type fakeKMS struct {
	responses map[string]fakeResponse
	calls     []string
	bodies    map[string]string
}

func (f *fakeKMS) Do(req *http.Request) (*http.Response, error) {
	op := strings.TrimPrefix(req.Header.Get("X-Amz-Target"), kmsTargetPrefix)
	f.calls = append(f.calls, op)

	if req.Body != nil {
		b, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		if f.bodies == nil {
			f.bodies = map[string]string{}
		}
		f.bodies[op] = string(b)
	}

	res, ok := f.responses[op]
	if !ok {
		res = fakeResponse{http.StatusBadRequest, `{"__type":"UnexpectedCall","message":"` + op + `"}`}
	}
	return &http.Response{
		StatusCode: res.status,
		Header:     http.Header{"Content-Type": []string{kmsJSONContentType}},
		Body:       io.NopCloser(strings.NewReader(res.body)),
		Request:    req,
	}, nil
}

func newFakeKMSClient(f *fakeKMS) *kms.Client {
	return kms.New(kms.Options{
		Region:      "us-east-1",
		Credentials: aws.AnonymousCredentials{},
		HTTPClient:  f,
		Retryer:     aws.NopRetryer{},
	})
}

// newPublicKeyResponse は secp256k1 の公開鍵を返す GetPublicKey 応答と、対応するアドレスを作る
func newPublicKeyResponse(t *testing.T) (body string, address string) {
	t.Helper()

	key, err := crypto.GenerateKey()
	require.NoError(t, err)
	pub := crypto.FromECDSAPub(&key.PublicKey)

	type identifiers struct {
		KeyType asn1.ObjectIdentifier
		Curve   asn1.ObjectIdentifier
	}
	der, err := asn1.Marshal(struct {
		Identifiers identifiers
		Pubkey      asn1.BitString
	}{
		Identifiers: identifiers{
			KeyType: asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1},
			Curve:   asn1.ObjectIdentifier{1, 3, 132, 0, 10},
		},
		Pubkey: asn1.BitString{Bytes: pub, BitLength: len(pub) * 8},
	})
	require.NoError(t, err)

	b, err := json.Marshal(map[string]string{
		"KeyId":     fakeKeyID,
		"PublicKey": base64.StdEncoding.EncodeToString(der),
	})
	require.NoError(t, err)

	return string(b), crypto.PubkeyToAddress(key.PublicKey).String()
}

func TestSetAliasUnit_IgnoresAlreadyExists(t *testing.T) {
	f := &fakeKMS{responses: map[string]fakeResponse{
		"CreateAlias": {http.StatusBadRequest, alreadyExistsBody},
	}}
	s := Signer{Client: newFakeKMSClient(f), ID: fakeKeyID}

	err := s.SetAlias(context.Background(), "0xabc")

	assert.NoError(t, err)
}

func TestSetAliasUnit_ReturnsOtherErrors(t *testing.T) {
	f := &fakeKMS{responses: map[string]fakeResponse{
		"CreateAlias": {http.StatusBadRequest, accessDeniedBody},
	}}
	s := Signer{Client: newFakeKMSClient(f), ID: fakeKeyID}

	err := s.SetAlias(context.Background(), "0xabc")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "AccessDeniedException")
}

func TestCreateSignerUnit_Success(t *testing.T) {
	pubBody, address := newPublicKeyResponse(t)
	f := &fakeKMS{responses: map[string]fakeResponse{
		"CreateKey":    {http.StatusOK, createKeyOKBody},
		"GetPublicKey": {http.StatusOK, pubBody},
		"CreateAlias":  {http.StatusOK, createAliasOKBody},
	}}

	s, err := CreateSigner(context.Background(), newFakeKMSClient(f), big.NewInt(1))

	require.NoError(t, err)
	require.NotNil(t, s)
	assert.Equal(t, fakeKeyID, s.ID)
	assert.Contains(t, f.bodies["CreateAlias"], `"alias/`+address+`"`)
	assert.Contains(t, f.bodies["CreateAlias"], fakeKeyID)
}

func TestCreateSignerUnit_AliasFailureReportsKeyID(t *testing.T) {
	pubBody, _ := newPublicKeyResponse(t)
	f := &fakeKMS{responses: map[string]fakeResponse{
		"CreateKey":    {http.StatusOK, createKeyOKBody},
		"GetPublicKey": {http.StatusOK, pubBody},
		"CreateAlias":  {http.StatusBadRequest, accessDeniedBody},
	}}

	_, err := CreateSigner(context.Background(), newFakeKMSClient(f), big.NewInt(1))

	require.Error(t, err)
	assert.Contains(t, err.Error(), fakeKeyID)
	assert.Contains(t, err.Error(), "AccessDeniedException")
}

func TestCreateSignerUnit_PublicKeyFailureReportsKeyID(t *testing.T) {
	f := &fakeKMS{responses: map[string]fakeResponse{
		"CreateKey":    {http.StatusOK, createKeyOKBody},
		"GetPublicKey": {http.StatusBadRequest, accessDeniedBody},
	}}

	_, err := CreateSigner(context.Background(), newFakeKMSClient(f), big.NewInt(1))

	require.Error(t, err)
	assert.Contains(t, err.Error(), fakeKeyID)
	assert.Contains(t, err.Error(), "AccessDeniedException")
	assert.NotContains(t, f.calls, "CreateAlias")
}
