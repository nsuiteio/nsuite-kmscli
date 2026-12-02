package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	kmsTargetPrefix  = "TrentService."
	readableKeyID    = "11111111-1111-1111-1111-111111111111"
	deniedKeyID      = "22222222-2222-2222-2222-222222222222"
	accessDeniedBody = `{"__type":"AccessDeniedException","message":"not authorized to perform: kms:ListResourceTags"}`
)

// fakeListKMS は ListAliases と鍵ごとの ListResourceTags の応答を差し替える HTTP クライアント
type fakeListKMS struct {
	aliasesBody string
	// 鍵IDごとの ListResourceTags 応答（未登録の鍵は AccessDenied）
	tagBodies     map[string]string
	tagCalledKeys []string
}

func (f *fakeListKMS) Do(req *http.Request) (*http.Response, error) {
	op := strings.TrimPrefix(req.Header.Get("X-Amz-Target"), kmsTargetPrefix)
	status, body := http.StatusBadRequest, `{"__type":"UnexpectedCall","message":"`+op+`"}`

	switch op {
	case "ListAliases":
		status, body = http.StatusOK, f.aliasesBody
	case "ListResourceTags":
		var in struct{ KeyId string }
		b, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(b, &in); err != nil {
			return nil, err
		}
		f.tagCalledKeys = append(f.tagCalledKeys, in.KeyId)
		if tb, ok := f.tagBodies[in.KeyId]; ok {
			status, body = http.StatusOK, tb
		} else {
			body = accessDeniedBody
		}
	}

	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/x-amz-json-1.1"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}, nil
}

func newFakeListClient(f *fakeListKMS) *kms.Client {
	return kms.New(kms.Options{
		Region:      "us-east-1",
		Credentials: aws.AnonymousCredentials{},
		HTTPClient:  f,
		Retryer:     aws.NopRetryer{},
	})
}

func newListFixture() *fakeListKMS {
	return &fakeListKMS{
		aliasesBody: `{"Aliases":[` +
			`{"AliasName":"alias/aws/ebs","TargetKeyId":"aws-managed"},` +
			`{"AliasName":"alias/0xDenied","TargetKeyId":"` + deniedKeyID + `"},` +
			`{"AliasName":"alias/0xReadable","TargetKeyId":"` + readableKeyID + `"},` +
			`{"AliasName":"alias/unassigned"}` +
			`]}`,
		tagBodies: map[string]string{
			readableKeyID: `{"Tags":[{"TagKey":"env","TagValue":"sand"}]}`,
		},
	}
}

func TestList_ContinuesWhenTagsAreNotReadable(t *testing.T) {
	f := newListFixture()
	var out, errOut bytes.Buffer

	err := List(context.Background(), newFakeListClient(f), true, &out, &errOut)

	require.NoError(t, err)
	lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
	require.Len(t, lines, 3)
	// タグを読めない鍵は、行を残したうえで読めなかったことを示す
	assert.Contains(t, lines[0], "0xDenied "+deniedKeyID)
	assert.Contains(t, lines[0], "AccessDeniedException")
	// 読めない鍵の後ろの鍵も表示される
	assert.Contains(t, lines[1], "0xReadable "+readableKeyID)
	assert.Contains(t, lines[1], "env:sand")
	assert.Contains(t, lines[2], "unassigned None")
	// 読めなかった件数を標準エラーに出す
	assert.Contains(t, errOut.String(), "1 key")
}

func TestList_SkipsTagLookupForAliasWithoutKey(t *testing.T) {
	f := newListFixture()
	var out, errOut bytes.Buffer

	err := List(context.Background(), newFakeListClient(f), true, &out, &errOut)

	require.NoError(t, err)
	assert.ElementsMatch(t, []string{deniedKeyID, readableKeyID}, f.tagCalledKeys)
}

func TestList_WithoutTagsDoesNotCallListResourceTags(t *testing.T) {
	f := newListFixture()
	var out, errOut bytes.Buffer

	err := List(context.Background(), newFakeListClient(f), false, &out, &errOut)

	require.NoError(t, err)
	assert.Empty(t, f.tagCalledKeys)
	assert.Empty(t, errOut.String())
	assert.Equal(t, 3, strings.Count(out.String(), "\n"))
}
