package bufpool

import (
	"bytes"
	"sync"
)

const (
	scannerBufInitialCap = 64 * 1024  // 64 KiB initial bufio.Scanner buffer.
	copyBufCap           = 32 * 1024  // 32 KiB io.CopyBuffer slice size.
	bufferInitialCap     = 4 * 1024   // 4 KiB initial bytes.Buffer capacity.
	maxPooledCap         = 256 * 1024 // Drop buffers above 256 KiB to avoid heap pinning.
)

var (
	scannerBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, scannerBufInitialCap)
			return &b
		},
	}
	bufferPool = sync.Pool{
		New: func() any {
			return bytes.NewBuffer(make([]byte, 0, bufferInitialCap))
		},
	}
	copyBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, copyBufCap)
			return &b
		},
	}
)

// GetScannerBuf returns a pooled 64 KiB byte slice pointer for bufio.Scanner.Buffer.
// Callers must return it via PutScannerBuf when scanning finishes.
func GetScannerBuf() *[]byte {
	return scannerBufPool.Get().(*[]byte)
}

// PutScannerBuf returns a scanner slice to the pool unless it is nil or grew
// beyond 256 KiB (discarded to prevent retaining outlier spikes).
func PutScannerBuf(p *[]byte) {
	if p == nil || cap(*p) > maxPooledCap {
		return
	}
	*p = (*p)[:cap(*p)]
	scannerBufPool.Put(p)
}

// GetBuffer returns a reset pooled bytes.Buffer with at least 4 KiB initial capacity.
// Callers must return it via PutBuffer after flushing or copying its bytes.
func GetBuffer() *bytes.Buffer {
	b := bufferPool.Get().(*bytes.Buffer)
	b.Reset()
	return b
}

// PutBuffer resets and returns b to the pool unless it is nil or grew beyond
// 256 KiB (discarded to prevent retaining outlier spikes).
func PutBuffer(b *bytes.Buffer) {
	if b == nil || b.Cap() > maxPooledCap {
		return
	}
	b.Reset()
	bufferPool.Put(b)
}

// GetCopyBuf returns a pooled 32 KiB byte slice pointer for io.CopyBuffer.
// Callers must return it via PutCopyBuf when the copy finishes.
func GetCopyBuf() *[]byte {
	return copyBufPool.Get().(*[]byte)
}

// PutCopyBuf returns a copy slice to the pool unless it is nil or grew beyond
// 256 KiB (discarded to prevent retaining outlier spikes).
func PutCopyBuf(p *[]byte) {
	if p == nil || cap(*p) > maxPooledCap {
		return
	}
	*p = (*p)[:cap(*p)]
	copyBufPool.Put(p)
}
