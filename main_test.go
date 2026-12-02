package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseTags(t *testing.T) {
	t.Run("name:value を複数受け取れる", func(t *testing.T) {
		tags, err := parseTags([]string{"tag1:value1", "tag2:value2"})

		require.NoError(t, err)
		require.Len(t, tags, 2)
		assert.Equal(t, "tag1", *tags[0].TagKey)
		assert.Equal(t, "value1", *tags[0].TagValue)
		assert.Equal(t, "tag2", *tags[1].TagKey)
		assert.Equal(t, "value2", *tags[1].TagValue)
	})

	t.Run("値にコロンを含んでも切り捨てない", func(t *testing.T) {
		tags, err := parseTags([]string{"url:https://example.com:8080/x"})

		require.NoError(t, err)
		require.Len(t, tags, 1)
		assert.Equal(t, "url", *tags[0].TagKey)
		assert.Equal(t, "https://example.com:8080/x", *tags[0].TagValue)
	})

	t.Run("空の値は許可する", func(t *testing.T) {
		tags, err := parseTags([]string{"flag:"})

		require.NoError(t, err)
		require.Len(t, tags, 1)
		assert.Equal(t, "", *tags[0].TagValue)
	})

	t.Run("コロンが無い引数はエラーにする", func(t *testing.T) {
		_, err := parseTags([]string{"tag1:value1", "tag2"})

		require.Error(t, err)
		assert.Contains(t, err.Error(), "tag2")
	})

	t.Run("名前が空の引数はエラーにする", func(t *testing.T) {
		_, err := parseTags([]string{":value"})

		require.Error(t, err)
	})
}
