package bufpool

import (
	"bytes"
	"testing"
)

func TestBufpool_LifecycleAndOversizedDiscard(t *testing.T) {
	t.Run("scanner buffer reuse, nil-safety, and discard >256KiB", func(t *testing.T) {
		PutScannerBuf(nil)

		p := GetScannerBuf()
		if p == nil || len(*p) != scannerBufInitialCap || cap(*p) < scannerBufInitialCap {
			t.Fatalf("unexpected scanner buffer: len=%d cap=%d", len(*p), cap(*p))
		}
		*p = (*p)[:0]
		PutScannerBuf(p)

		// Returned slice length is restored to cap so callers can pass it directly to Buffer().
		p2 := GetScannerBuf()
		if len(*p2) < scannerBufInitialCap {
			t.Fatalf("expected restored length >= %d, got %d", scannerBufInitialCap, len(*p2))
		}
		PutScannerBuf(p2)

		huge := make([]byte, maxPooledCap+1)
		PutScannerBuf(&huge)
		next := GetScannerBuf()
		if cap(*next) > maxPooledCap {
			t.Fatalf("oversized scanner buffer (cap=%d) must not be retained in pool", cap(*next))
		}
		PutScannerBuf(next)
	})

	t.Run("bytes.Buffer reset, nil-safety, and discard >256KiB", func(t *testing.T) {
		PutBuffer(nil)

		buf := GetBuffer()
		if buf == nil || buf.Len() != 0 || buf.Cap() < bufferInitialCap {
			t.Fatalf("unexpected buffer: len=%d cap=%d", buf.Len(), buf.Cap())
		}
		buf.WriteString("hello")
		PutBuffer(buf)

		buf2 := GetBuffer()
		if buf2.Len() != 0 {
			t.Fatalf("expected reset buffer on GetBuffer, got len=%d", buf2.Len())
		}
		PutBuffer(buf2)

		huge := bytes.NewBuffer(make([]byte, 0, maxPooledCap+1))
		PutBuffer(huge)
		next := GetBuffer()
		if next.Cap() > maxPooledCap {
			t.Fatalf("oversized buffer (cap=%d) must not be retained in pool", next.Cap())
		}
		PutBuffer(next)
	})

	t.Run("copy buffer reuse, nil-safety, and discard >256KiB", func(t *testing.T) {
		PutCopyBuf(nil)

		p := GetCopyBuf()
		if p == nil || len(*p) != copyBufCap || cap(*p) < copyBufCap {
			t.Fatalf("unexpected copy buffer: len=%d cap=%d", len(*p), cap(*p))
		}
		*p = (*p)[:16]
		PutCopyBuf(p)

		p2 := GetCopyBuf()
		if len(*p2) < copyBufCap {
			t.Fatalf("expected restored length >= %d, got %d", copyBufCap, len(*p2))
		}
		PutCopyBuf(p2)

		huge := make([]byte, maxPooledCap+1)
		PutCopyBuf(&huge)
		next := GetCopyBuf()
		if cap(*next) > maxPooledCap {
			t.Fatalf("oversized copy buffer (cap=%d) must not be retained in pool", cap(*next))
		}
		PutCopyBuf(next)
	})
}
