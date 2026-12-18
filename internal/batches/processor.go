package batches

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/goroute-ai/ai-gateway-go/internal/auth"
	"github.com/goroute-ai/ai-gateway-go/internal/bufpool"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	"github.com/goroute-ai/ai-gateway-go/internal/finops"
	"github.com/goroute-ai/ai-gateway-go/internal/guardrails"
	"github.com/goroute-ai/ai-gateway-go/internal/logger"
	"github.com/goroute-ai/ai-gateway-go/internal/router"
	"github.com/goroute-ai/ai-gateway-go/internal/storage"
)

// ErrOutputLimit is returned by OutputWriter.Append when a batch output
// exceeds its configured byte limit.
var ErrOutputLimit = errors.New("batch output limit exceeded")

// OutputWriter streams newline-delimited JSON output while enforcing a byte
// limit and computing a running SHA-256 digest.
type OutputWriter struct {
	w            *bufio.Writer
	hasher       hash.Hash
	maxBytes     int64
	bytesWritten int64
}

// NewOutputWriter constructs an OutputWriter capped at maxBytes.
func NewOutputWriter(w *bufio.Writer, maxBytes int64) *OutputWriter {
	return &OutputWriter{
		w:        w,
		maxBytes: maxBytes,
	}
}

// Append writes a single JSONL line followed by a newline if within maxBytes.
func (w *OutputWriter) Append(line []byte) error {
	need := int64(len(line)) + 1
	if w.bytesWritten+need > w.maxBytes {
		return ErrOutputLimit
	}
	if _, err := w.w.Write(line); err != nil {
		return err
	}
	if err := w.w.WriteByte('\n'); err != nil {
		return err
	}
	if w.hasher == nil {
		w.hasher = sha256.New()
	}
	_, _ = w.hasher.Write(line)
	_, _ = w.hasher.Write([]byte{'\n'})
	w.bytesWritten += need
	return nil
}

// Flush flushes buffered output to the underlying writer.
func (w *OutputWriter) Flush() error {
	return w.w.Flush()
}

// BytesWritten returns the total number of bytes appended.
func (w *OutputWriter) BytesWritten() int64 {
	return w.bytesWritten
}

// SHA256 returns the lowercase hex SHA-256 digest of all appended bytes.
func (w *OutputWriter) SHA256() string {
	if w.hasher == nil {
		return ""
	}
	return hex.EncodeToString(w.hasher.Sum(nil))
}

type batchLineItem struct {
	CustomID string                      `json:"custom_id"`
	Method   string                      `json:"method"`
	URL      string                      `json:"url"`
	Body     domain.CanonicalChatRequest `json:"body"`
}

type jobRuntime struct {
	batch             *domain.CanonicalBatch
	job               JobOverride
	local             bool
	idCtx             *domain.IdentityContext
	inputFile         *domain.CanonicalFile
	quotaHeaders      http.Header
	leaseTTL          time.Duration
	maxOutputBytes    int64
	workerID          string
	counts            domain.BatchCounts
	checkpoint        int64
	totalActualTokens int
	totalCostMicros   int64
	abortReason       string
	cancelled         bool
	spendPersistErr   error
}

type preparedLine struct {
	itemCtx          context.Context
	origModel        string
	prc              guardrails.PipelineRequestContext
	setSettlementID  func(string)
	releaseItemQuota ItemQuotaReleaseFunc
}

// RunLocalBatchJob executes a batch in non-durable local goroutine mode with
// panic isolation.
func (s *Service) RunLocalBatchJob(ctx context.Context, batch *domain.CanonicalBatch, job JobOverride) {
	defer func() {
		if r := recover(); r != nil {
			if s.pool != nil {
				s.pool.RecordPanic()
			}
			logger.Error("Batch worker panic recovered", "batch_id", batch.ID, "panic", r)
			now := time.Now().UTC()
			_ = s.store.UpdateBatchStatus(context.Background(), batch.ID, "failed", "", batch.RequestCounts, &now)
		}
	}()
	_ = s.store.UpdateBatchStatus(ctx, batch.ID, "in_progress", "", batch.RequestCounts, nil)
	s.ProcessBatchJob(ctx, batch, job, true)
}

// ProcessBatchJob executes one claimed batch, streaming JSONL output to a
// per-attempt temporary file and atomically renaming it on success. It never
// buffers the full output in memory.
func (s *Service) ProcessBatchJob(ctx context.Context, batch *domain.CanonicalBatch, job JobOverride, local bool) {
	rt, ok := s.prepareJobRuntime(ctx, batch, job, local)
	if !ok {
		return
	}
	defer s.releaseJobQuotas(rt)

	if batchWindowExpired(batch, time.Now().UTC()) {
		now := time.Now().UTC()
		_ = s.finalizeJob(batch, local, "expired", "", "", batch.RequestCounts, "batch completion window expired", &now)
		return
	}

	diskFile, tmp, out, cleanupFiles, ok := s.openJobFiles(rt)
	if !ok {
		return
	}
	defer cleanupFiles()

	scannerErr := s.processJobLines(ctx, rt, diskFile, out)
	s.completeJobOutput(rt, tmp, out, scannerErr)
}

// HydrateBatchIdentity resolves the authoritative IdentityContext for a claimed
// batch job. When a remote replica claims a batch lease without in-memory
// override state, it re-authenticates the submitting virtual key from storage
// so model, endpoint, routing-tag, and budget policies remain enforced and
// revoked or cross-tenant keys fail closed.
func (s *Service) HydrateBatchIdentity(ctx context.Context, batch *domain.CanonicalBatch, override *domain.IdentityContext) (*domain.IdentityContext, string) {
	if override != nil {
		return override, ""
	}
	if batch.VirtualKeyID != "" && s.deps.AuthenticateVirtualKeyByID != nil {
		hydrated, err := s.deps.AuthenticateVirtualKeyByID(ctx, batch.VirtualKeyID)
		if err != nil {
			return nil, "batch virtual key identity unavailable or revoked"
		}
		if hydrated != nil {
			if hydrated.OrgID != batch.OrgID {
				return nil, "batch virtual key organization mismatch"
			}
			return hydrated, ""
		}
	}
	return &domain.IdentityContext{
		OrgID:        batch.OrgID,
		TeamID:       batch.TeamID,
		VirtualKeyID: batch.VirtualKeyID,
		UserID:       batch.UserID,
	}, ""
}

func (s *Service) prepareJobRuntime(ctx context.Context, batch *domain.CanonicalBatch, job JobOverride, local bool) (*jobRuntime, bool) {
	idCtx, idErrMsg := s.HydrateBatchIdentity(ctx, batch, job.Identity)
	if idErrMsg != "" {
		finishedAt := time.Now().UTC()
		_ = s.finalizeJob(batch, local, "failed", "", "", batch.RequestCounts, idErrMsg, &finishedAt)
		return nil, false
	}
	if job.ReleaseBudget == nil && batch.ReservedCostMicros > 0 {
		finishedAt := time.Now().UTC()
		_ = s.finalizeJob(batch, local, "failed", "", "", batch.RequestCounts, "batch budget settlement context unavailable after replica restart", &finishedAt)
		return nil, false
	}

	inputFile := job.InputFile
	if inputFile == nil {
		fetched, err := s.store.GetFile(ctx, batch.OrgID, batch.InputFileID)
		if err != nil || fetched == nil {
			finishedAt := time.Now().UTC()
			_ = s.finalizeJob(batch, local, "failed", "", "", batch.RequestCounts, "batch input file is no longer available", &finishedAt)
			return nil, false
		}
		inputFile = fetched
	}

	quotaHeaders := job.QuotaHeaders
	if quotaHeaders == nil {
		quotaHeaders = make(http.Header)
	}

	cfg := s.config()
	leaseTTL := cfg.LeaseDuration
	if leaseTTL <= 0 {
		leaseTTL = defaultLeaseDuration
	}
	maxOutputBytes := cfg.MaxOutputBytes
	if maxOutputBytes <= 0 {
		maxOutputBytes = defaultBatchOutputBytes
	}
	maxOutputBytes = min(maxOutputBytes, MaxOutputBytesCap)

	workerID := batch.LeaseOwner
	if workerID == "" {
		workerID = "local-batch-worker"
	}

	return &jobRuntime{
		batch:          batch,
		job:            job,
		local:          local,
		idCtx:          idCtx,
		inputFile:      inputFile,
		quotaHeaders:   quotaHeaders,
		leaseTTL:       leaseTTL,
		maxOutputBytes: maxOutputBytes,
		workerID:       workerID,
	}, true
}

func (s *Service) releaseJobQuotas(rt *jobRuntime) {
	if s.deps.ReleaseBatchEnqueuedTokens != nil {
		_ = s.deps.ReleaseBatchEnqueuedTokens(context.Background(), rt.idCtx, rt.batch.ID)
	}
	if rt.job.ReleaseBudget == nil {
		return
	}
	hasSpendWorker := s.deps.HasSpendWorker != nil && s.deps.HasSpendWorker()
	if hasSpendWorker {
		rt.job.ReleaseBudget(-1, -1)
		return
	}
	if rt.totalActualTokens > 0 || rt.totalCostMicros > 0 {
		rt.job.ReleaseBudget(rt.totalActualTokens, rt.totalCostMicros)
		return
	}
	rt.job.ReleaseBudget(-1, -1)
}

func (s *Service) openJobFiles(rt *jobRuntime) (*os.File, *os.File, *OutputWriter, func(), bool) {
	now := time.Now().UTC()
	diskFile, err := s.openInputFile(rt.inputFile.StoragePath)
	if err != nil {
		_ = s.finalizeJob(rt.batch, rt.local, "failed", "", "", rt.batch.RequestCounts, "failed to open batch input file", &now)
		return nil, nil, nil, nil, false
	}

	tmp, err := os.CreateTemp(s.storageDir(), ".batch-output-*")
	if err != nil {
		_ = diskFile.Close()
		_ = s.finalizeJob(rt.batch, rt.local, "failed", "", "", rt.batch.RequestCounts, "failed to create batch output staging file", &now)
		return nil, nil, nil, nil, false
	}
	tmpPath := tmp.Name()
	_ = tmp.Chmod(0o600)

	cleanup := func() {
		_ = diskFile.Close()
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}
	// Wrap tmpPath clearing via a closure-friendly rename helper in completeJobOutput:
	// os.Remove on a renamed path is a harmless ENOENT no-op.
	out := NewOutputWriter(bufio.NewWriterSize(tmp, 64*1024), rt.maxOutputBytes)
	return diskFile, tmp, out, cleanup, true
}

func (s *Service) processJobLines(ctx context.Context, rt *jobRuntime, diskFile *os.File, out *OutputWriter) error {
	scanner := bufio.NewScanner(diskFile)
	bufPtr := bufpool.GetScannerBuf()
	defer bufpool.PutScannerBuf(bufPtr)
	scanner.Buffer((*bufPtr)[:0], MaxJSONLRecordBytes)

	for scanner.Scan() {
		if ctx.Err() != nil {
			rt.abortReason = "shutdown"
			break
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if !s.checkLinePreconditions(ctx, rt) {
			break
		}
		rt.checkpoint++
		rt.counts.Total++

		if !s.executeBatchLine(ctx, rt, line, out) {
			break
		}
	}
	return scanner.Err()
}

func (s *Service) checkLinePreconditions(ctx context.Context, rt *jobRuntime) bool {
	if batchWindowExpired(rt.batch, time.Now().UTC()) {
		finishedAt := time.Now().UTC()
		_ = s.finalizeJob(rt.batch, rt.local, "expired", "", "", rt.counts, "batch completion window expired", &finishedAt)
		rt.abortReason = "expired"
		return false
	}
	if rt.local {
		cur, getErr := s.store.GetBatch(ctx, rt.batch.OrgID, rt.batch.ID)
		if getErr != nil || cur == nil || cur.Status != "in_progress" {
			rt.cancelled = true
			rt.abortReason = "cancelled"
			return false
		}
		return true
	}
	ok, renewErr := s.store.RenewBatchJobLease(ctx, rt.batch.ID, rt.workerID, rt.leaseTTL, rt.checkpoint)
	if renewErr != nil {
		logger.WarnContext(ctx, "Batch lease renewal failed", "batch_id", rt.batch.ID, "error", renewErr.Error())
		rt.abortReason = "lease_lost"
		return false
	}
	if !ok {
		rt.abortReason = "cancelled"
		return false
	}
	return true
}

func (s *Service) executeBatchLine(ctx context.Context, rt *jobRuntime, line string, out *OutputWriter) bool {
	var item batchLineItem
	if err := json.Unmarshal([]byte(line), &item); err != nil {
		rt.counts.Failed++
		return true
	}

	if errEntry := s.authorizeBatchLine(ctx, rt.idCtx, &item); errEntry != nil {
		rt.counts.Failed++
		return appendBatchOutput(rt, out, errEntry)
	}

	prep, errEntry := s.prepareBatchLine(ctx, rt, &item)
	if errEntry != nil {
		rt.counts.Failed++
		return appendBatchOutput(rt, out, errEntry)
	}

	return s.dispatchAndRecordBatchLine(rt, &item, prep, out)
}

func (s *Service) authorizeBatchLine(ctx context.Context, idCtx *domain.IdentityContext, item *batchLineItem) []byte {
	if s.deps.AuthorizeRequestedModel != nil {
		if err := s.deps.AuthorizeRequestedModel(ctx, idCtx, item.Body.Model); err != nil {
			return marshalBatchErrorEntry(item.CustomID, http.StatusForbidden, "model_not_permitted", err.Error())
		}
	}
	if s.deps.HasCustomAuthorizer == nil || !s.deps.HasCustomAuthorizer() || s.deps.EvaluateCustomAuthorizer == nil {
		return nil
	}
	itemMethod := strings.TrimSpace(item.Method)
	if itemMethod == "" {
		itemMethod = http.MethodPost
	}
	itemPath := strings.TrimSpace(item.URL)
	if itemPath == "" {
		itemPath = "/v1/chat/completions"
	}
	if err := s.deps.EvaluateCustomAuthorizer(ctx, &auth.AuthzRequest{
		Identity:     idCtx,
		Action:       auth.AuthzActionInference,
		ResourceType: "model",
		ResourceID:   item.Body.Model,
		Model:        item.Body.Model,
		HTTPMethod:   itemMethod,
		HTTPPath:     itemPath,
	}); err != nil {
		statusCode, errCode := gatewayErrorStatusAndCode(err, http.StatusForbidden, "custom_authorization_denied")
		return marshalBatchErrorEntry(item.CustomID, statusCode, errCode, err.Error())
	}
	return nil
}

func (s *Service) prepareBatchLine(ctx context.Context, rt *jobRuntime, item *batchLineItem) (*preparedLine, []byte) {
	itemReq := (&http.Request{Header: rt.quotaHeaders.Clone()}).WithContext(ctx)
	if s.deps.ApplyChatRoutingHints != nil {
		if gwErr := s.deps.ApplyChatRoutingHints(itemReq, rt.idCtx, &item.Body); gwErr != nil {
			code := gwErr.Code
			if code == "" {
				code = "invalid_routing_hints"
			}
			return nil, marshalBatchErrorEntry(item.CustomID, gwErr.StatusCode, code, gwErr.Message)
		}
	}

	origModel := item.Body.Model
	var prc guardrails.PipelineRequestContext
	if s.deps.EvaluateChatInputGuardrails != nil {
		var guardrailErr error
		prc, guardrailErr = s.deps.EvaluateChatInputGuardrails(ctx, itemReq, rt.idCtx, &item.Body)
		if guardrailErr != nil {
			status, code, msg := guardrailErrorFields(guardrailErr, http.StatusBadRequest, "guardrail_rejected", "Request rejected by organization guardrail policy")
			return nil, marshalBatchErrorEntry(item.CustomID, status, code, msg)
		}
	}

	itemCtx := ctx
	setSettlementID := func(string) {}
	if s.deps.PrepareItemQuotaState != nil {
		var quotaStateErr error
		itemCtx, setSettlementID, quotaStateErr = s.deps.PrepareItemQuotaState(
			ctx, itemReq, rt.idCtx, item.Body.User, item.Body.Metadata, item.Body.GoRouteExtensions,
		)
		if quotaStateErr != nil {
			status, code := gatewayErrorStatusAndCode(quotaStateErr, http.StatusBadRequest, "invalid_quota_attribute")
			return nil, marshalBatchErrorEntry(item.CustomID, status, code, quotaStateErr.Error())
		}
	}

	itemRequestID := "batch_item_" + uuid.NewString()
	item.Body.RequestID = itemRequestID
	prc.RequestID = itemRequestID

	releaseItemQuota := ItemQuotaReleaseFunc(func(int, int, int64) {})
	if s.deps.AcquireBatchItemQuota != nil {
		var quotaErr error
		releaseItemQuota, quotaErr = s.deps.AcquireBatchItemQuota(itemCtx, rt.idCtx, &item.Body, itemRequestID)
		if quotaErr != nil {
			status, code := gatewayErrorStatusAndCode(quotaErr, http.StatusServiceUnavailable, "quota_policy_unavailable")
			return nil, marshalBatchErrorEntryWithID(itemRequestID, item.CustomID, status, code, quotaErr.Error())
		}
	}

	return &preparedLine{
		itemCtx:          itemCtx,
		origModel:        origModel,
		prc:              prc,
		setSettlementID:  setSettlementID,
		releaseItemQuota: releaseItemQuota,
	}, nil
}

func (s *Service) dispatchAndRecordBatchLine(
	rt *jobRuntime,
	item *batchLineItem,
	prep *preparedLine,
	out *OutputWriter,
) bool {
	spendRequestID := "bt_" + uuid.NewSHA1(uuid.NameSpaceOID, []byte(rt.batch.ID+"\x00"+item.CustomID)).String()
	prep.setSettlementID(spendRequestID)

	resp, meta, err := s.deps.ExecuteChat(prep.itemCtx, rt.idCtx, &item.Body)
	if err != nil {
		prep.releaseItemQuota(-1, -1, -1)
		rt.counts.Failed++
		status, code, msg := dispatchErrorFields(err)
		return appendBatchOutput(rt, out, marshalBatchErrorEntry(item.CustomID, status, code, msg))
	}

	return s.settleAndEmitBatchSuccess(rt, item, prep, spendRequestID, resp, meta, out)
}

func (s *Service) settleAndEmitBatchSuccess(
	rt *jobRuntime,
	item *batchLineItem,
	prep *preparedLine,
	spendRequestID string,
	resp *domain.CanonicalChatResponse,
	meta *router.ExecutionMeta,
	out *OutputWriter,
) bool {
	gm, depID, pricingVer, provenance := extractWinningModelMeta(meta)
	costMicros := finops.CalculateCostMicros(gm, resp.Usage)
	prep.releaseItemQuota(resp.Usage.PromptTokens, resp.Usage.CompletionTokens, costMicros)
	rt.totalActualTokens += resp.Usage.TotalTokens
	rt.totalCostMicros += costMicros

	var sanitizeErr error
	if s.deps.EvaluateChatOutputGuardrails != nil {
		sanitizeErr = s.deps.EvaluateChatOutputGuardrails(prep.itemCtx, prep.prc, resp)
	}
	status := http.StatusOK
	if sanitizeErr != nil {
		status, _ = gatewayErrorStatusAndCode(sanitizeErr, http.StatusServiceUnavailable, "")
	}

	if s.deps.HasSpendWorker != nil && s.deps.HasSpendWorker() && s.deps.RecordSpend != nil {
		rt.spendPersistErr = s.deps.RecordSpend(prep.itemCtx, domain.SpendEvent{
			ID:                      "sp_" + uuid.NewString(),
			RequestID:               spendRequestID,
			OrgID:                   rt.idCtx.OrgID,
			TeamID:                  rt.idCtx.TeamID,
			ProjectID:               rt.idCtx.ProjectID,
			UserID:                  rt.idCtx.UserID,
			VirtualKeyID:            rt.idCtx.VirtualKeyID,
			Endpoint:                "/v1/batches",
			Modality:                domain.ModalityBatch,
			RequestedModel:          prep.origModel,
			ResolvedModel:           resp.Model,
			Provider:                resp.Provider,
			DeploymentID:            depID,
			PricingVersion:          pricingVer,
			PricingStatus:           domain.ResolvePricingStatus(gm),
			PricingProvenanceSource: provenance,
			Usage:                   resp.Usage,
			CostMicros:              costMicros,
			StatusCode:              status,
			CreatedAt:               time.Now().UTC(),
		})
		if rt.spendPersistErr != nil {
			rt.counts.Failed++
			return false
		}
	}

	if sanitizeErr != nil {
		rt.counts.Failed++
		_, code, msg := guardrailErrorFields(sanitizeErr, status, "guardrail_policy_unavailable", "Response withheld by organization guardrail policy")
		return appendBatchOutput(rt, out, marshalBatchErrorEntry(item.CustomID, status, code, msg))
	}

	rt.counts.Completed++
	succItem := map[string]any{
		"id":        "batch_req_" + uuid.NewString(),
		"custom_id": item.CustomID,
		"response": map[string]any{
			"status_code": http.StatusOK,
			"request_id":  resp.ID,
			"body":        resp,
		},
		"error": nil,
	}
	sb, _ := json.Marshal(succItem)
	return appendBatchOutput(rt, out, sb)
}

func (s *Service) completeJobOutput(rt *jobRuntime, tmp *os.File, out *OutputWriter, scannerErr error) {
	finishedAt := time.Now().UTC()
	if s.handleJobAborts(rt, scannerErr, &finishedAt) {
		return
	}

	finalPath, outID, ok := s.commitTempOutputFile(rt, tmp, out, &finishedAt)
	if !ok {
		return
	}

	if !s.verifyFinalLeaseOrStatus(rt) {
		_ = os.Remove(finalPath)
		return
	}

	outFile := &domain.CanonicalFile{
		ID:            outID,
		OrgID:         rt.batch.OrgID,
		TeamID:        rt.batch.TeamID,
		Bytes:         out.BytesWritten(),
		CreatedAt:     time.Now().UTC(),
		Filename:      rt.batch.ID + "_output.jsonl",
		Purpose:       "batch_output",
		Status:        "processed",
		ContentSHA256: out.SHA256(),
		StoragePath:   finalPath,
	}
	if err := s.store.CreateFile(context.Background(), outFile); err != nil {
		_ = os.Remove(finalPath)
		_ = s.finalizeJob(rt.batch, rt.local, "failed", "", "", rt.counts, "failed to persist batch output metadata", &finishedAt)
		logger.Error("Failed to persist batch output metadata", "batch_id", rt.batch.ID, "error", err)
		return
	}

	if err := s.finalizeJob(rt.batch, rt.local, "completed", outID, "", rt.counts, "", &finishedAt); err != nil {
		// A late cancel or lease takeover must not leave an orphaned files row
		// or an unreferenced on-disk output.
		_ = s.store.DeleteFile(context.Background(), rt.batch.OrgID, outID)
		_ = os.Remove(finalPath)
		if errors.Is(err, storage.ErrBatchAlreadyTerminal) {
			logger.Info("Batch reached a terminal state before output finalization", "batch_id", rt.batch.ID)
			return
		}
		logger.Error("Failed to persist batch completion", "batch_id", rt.batch.ID, "error", err)
		return
	}

	logger.Info("Batch processing completed",
		"component", "batches",
		"batch_id", rt.batch.ID,
		"total", rt.counts.Total,
		"completed", rt.counts.Completed,
		"failed", rt.counts.Failed,
	)
}

func (s *Service) handleJobAborts(rt *jobRuntime, scannerErr error, finishedAt *time.Time) bool {
	switch rt.abortReason {
	case "expired", "cancelled", "shutdown":
		return true
	case "lease_lost":
		if !rt.cancelled && !rt.local {
			// Another replica owns the lease; do not overwrite its state.
			logger.Info("Batch job lease lost during processing", "batch_id", rt.batch.ID)
		}
		return true
	case "output_limit":
		message := fmt.Sprintf("batch output exceeds the configured limit of %d bytes", rt.maxOutputBytes)
		_ = s.finalizeJob(rt.batch, rt.local, "failed", "", "", rt.counts, message, finishedAt)
		logger.Error("Batch output limit exceeded", "batch_id", rt.batch.ID, "limit_bytes", rt.maxOutputBytes)
		return true
	case "output_write":
		_ = s.finalizeJob(rt.batch, rt.local, "failed", "", "", rt.counts, "failed to persist batch output", finishedAt)
		return true
	}

	if scannerErr != nil || rt.spendPersistErr != nil {
		message := "failed to scan batch input"
		if scannerErr != nil {
			message = "failed to scan batch input: " + scannerErr.Error()
		} else if rt.spendPersistErr != nil {
			message = "failed to persist spend event: " + rt.spendPersistErr.Error()
		}
		_ = s.finalizeJob(rt.batch, rt.local, "failed", "", "", rt.counts, message, finishedAt)
		logger.Error("Batch processing failed", "batch_id", rt.batch.ID, "error", message)
		return true
	}
	return false
}

func (s *Service) commitTempOutputFile(rt *jobRuntime, tmp *os.File, out *OutputWriter, finishedAt *time.Time) (string, string, bool) {
	if err := out.Flush(); err != nil {
		_ = s.finalizeJob(rt.batch, rt.local, "failed", "", "", rt.counts, "failed to flush batch output", finishedAt)
		return "", "", false
	}
	if err := tmp.Sync(); err != nil {
		_ = s.finalizeJob(rt.batch, rt.local, "failed", "", "", rt.counts, "failed to sync batch output", finishedAt)
		return "", "", false
	}
	if err := tmp.Close(); err != nil {
		_ = s.finalizeJob(rt.batch, rt.local, "failed", "", "", rt.counts, "failed to close batch output", finishedAt)
		return "", "", false
	}

	outID := "file-" + uuid.NewString()
	finalPath := filepath.Join(s.storageDir(), outID)
	if err := os.Rename(tmp.Name(), finalPath); err != nil {
		_ = s.finalizeJob(rt.batch, rt.local, "failed", "", "", rt.counts, "failed to stage batch output", finishedAt)
		return "", "", false
	}
	return finalPath, outID, true
}

func (s *Service) verifyFinalLeaseOrStatus(rt *jobRuntime) bool {
	if rt.local {
		cur, getErr := s.store.GetBatch(context.Background(), rt.batch.OrgID, rt.batch.ID)
		return getErr == nil && cur != nil && cur.Status == "in_progress"
	}
	ok, renewErr := s.store.RenewBatchJobLease(context.Background(), rt.batch.ID, rt.workerID, rt.leaseTTL, rt.checkpoint)
	return renewErr == nil && ok
}

func (s *Service) finalizeJob(
	batch *domain.CanonicalBatch,
	local bool,
	status, outputFileID, errorFileID string,
	counts domain.BatchCounts,
	lastErr string,
	completedAt *time.Time,
) error {
	if local {
		cur, err := s.store.GetBatch(context.Background(), batch.OrgID, batch.ID)
		if err == nil && cur != nil && batchStatusIsTerminal(cur.Status) {
			return storage.ErrBatchAlreadyTerminal
		}
		return s.store.UpdateBatchStatus(context.Background(), batch.ID, status, outputFileID, counts, completedAt)
	}
	return s.store.FinalizeBatchJob(context.Background(), batch.ID, batch.LeaseOwner, status, outputFileID, errorFileID, counts, lastErr, completedAt)
}

func (s *Service) storageDir() string {
	if s.deps.StorageDir != nil {
		return s.deps.StorageDir()
	}
	return os.TempDir()
}

func appendBatchOutput(rt *jobRuntime, out *OutputWriter, line []byte) bool {
	if err := out.Append(line); err != nil {
		if errors.Is(err, ErrOutputLimit) {
			rt.abortReason = "output_limit"
		} else {
			rt.abortReason = "output_write"
		}
		return false
	}
	return true
}

func batchWindowExpired(batch *domain.CanonicalBatch, now time.Time) bool {
	return batch.CompletionWindow == "24h" && !batch.CreatedAt.IsZero() && now.Sub(batch.CreatedAt) > 24*time.Hour
}

func batchStatusIsTerminal(status string) bool {
	switch status {
	case "completed", "failed", "expired", "cancelled":
		return true
	default:
		return false
	}
}

func extractWinningModelMeta(meta *router.ExecutionMeta) (*domain.GlobalModel, string, int, string) {
	if meta == nil || meta.WinningDeployment == nil {
		return nil, "", 0, ""
	}
	gm := meta.WinningDeployment.GlobalModel
	var pricingVer int
	var provenance string
	if gm != nil {
		pricingVer = gm.PricingVersion
		provenance = gm.PricingProvenanceSource
	}
	return gm, meta.WinningDeployment.ID, pricingVer, provenance
}

func gatewayErrorStatusAndCode(err error, defaultStatus int, defaultCode string) (int, string) {
	status, code := defaultStatus, defaultCode
	var gwErr *domain.GatewayError
	if errors.As(err, &gwErr) && gwErr != nil {
		if gwErr.StatusCode != 0 {
			status = gwErr.StatusCode
		}
		if gwErr.Code != "" {
			code = gwErr.Code
		}
	}
	return status, code
}

func guardrailErrorFields(err error, defaultStatus int, defaultCode, defaultMsg string) (int, string, string) {
	status, code, msg := defaultStatus, defaultCode, defaultMsg
	var gwErr *domain.GatewayError
	if errors.As(err, &gwErr) && gwErr != nil {
		if gwErr.StatusCode != 0 {
			status = gwErr.StatusCode
		}
		if gwErr.Code != "" {
			code = gwErr.Code
		}
		if gwErr.StatusCode < http.StatusInternalServerError && gwErr.Message != "" {
			msg = gwErr.Message
		}
	}
	return status, code, msg
}

func dispatchErrorFields(err error) (int, string, string) {
	status := 0
	code, msg := "batch_request_failed", err.Error()
	var gwErr *domain.GatewayError
	if errors.As(err, &gwErr) && gwErr != nil && gwErr.StatusCode != 0 {
		status = gwErr.StatusCode
		if gwErr.Code != "" {
			code = gwErr.Code
		}
		if gwErr.Message != "" {
			msg = gwErr.Message
		}
	}
	return status, code, msg
}

func marshalBatchErrorEntry(customID string, status int, code, message string) []byte {
	return marshalBatchErrorEntryWithID("batch_req_"+uuid.NewString(), customID, status, code, message)
}

func marshalBatchErrorEntryWithID(id, customID string, status int, code, message string) []byte {
	var respObj any
	if status > 0 {
		respObj = map[string]any{"status_code": status}
	}
	b, _ := json.Marshal(map[string]any{
		"id":        id,
		"custom_id": customID,
		"response":  respObj,
		"error": map[string]any{
			"code":    code,
			"message": message,
		},
	})
	return b
}
