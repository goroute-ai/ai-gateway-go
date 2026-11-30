package gateway

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDefaultSDKHTTPClientHasBoundedTransportTimeouts(t *testing.T) {
	t.Parallel()

	remoteClient := NewClient("http://127.0.0.1:8080", "sk-gw-test")
	require.NotNil(t, remoteClient.httpClient)
	assert.NotSame(t, http.DefaultClient, remoteClient.httpClient)
	assert.Zero(t, remoteClient.httpClient.Timeout, "client-wide timeout must stay 0 so long SSE streams are not truncated")

	tr, ok := remoteClient.httpClient.Transport.(*http.Transport)
	require.True(t, ok)
	assert.NotNil(t, tr.DialContext)
	assert.Greater(t, tr.TLSHandshakeTimeout, time.Duration(0))
	assert.Greater(t, tr.ResponseHeaderTimeout, time.Duration(0))
	assert.Greater(t, tr.IdleConnTimeout, time.Duration(0))

	embeddedClient, err := New(WithSilentLogs())
	require.NoError(t, err)
	defer embeddedClient.Close()
	assert.NotSame(t, http.DefaultClient, embeddedClient.httpClient)
}
