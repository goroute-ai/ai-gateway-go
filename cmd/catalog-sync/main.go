package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
	"github.com/goroute-ai/ai-gateway-go/internal/domain"
	catalog "github.com/goroute-ai/ai-gateway-go/internal/modelcatalog"
)

type seedModelEntry struct {
	MaxTokens                    int     `json:"max_tokens"`
	MaxInputTokens               int     `json:"max_input_tokens"`
	MaxOutputTokens              int     `json:"max_output_tokens"`
	InputCostPerToken            float64 `json:"input_cost_per_token"`
	OutputCostPerToken           float64 `json:"output_cost_per_token"`
	OutputCostPerReasoningToken  float64 `json:"output_cost_per_reasoning_token"`
	InputCostPerImage            float64 `json:"input_cost_per_image"`
	CacheReadInputTokenCost      float64 `json:"cache_read_input_token_cost"`
	CacheCreationInputTokenCost  float64 `json:"cache_creation_input_token_cost"`
	OutputCostPerImage           float64 `json:"output_cost_per_image"`
	InputCostPerSecond           float64 `json:"input_cost_per_second"`
	InputCostPerAudioPerSecond   float64 `json:"input_cost_per_audio_per_second"`
	InputCostPerCharacter        float64 `json:"input_cost_per_character"`
	InputCostPerQuery            float64 `json:"input_cost_per_query"`
	Provider                     string  `json:"-"`
	Mode                         string  `json:"mode"`
	SupportsFunctionCalling      *bool   `json:"supports_function_calling"`
	SupportsParallelFunctionCall *bool   `json:"supports_parallel_function_calling"`
	SupportsVision               *bool   `json:"supports_vision"`
	SupportsReasoning            *bool   `json:"supports_reasoning"`
	SupportsPromptCaching        *bool   `json:"supports_prompt_caching"`
	SupportsResponseSchema       *bool   `json:"supports_response_schema"`
	SupportsAudioInput           *bool   `json:"supports_audio_input"`
	SupportsAudioOutput          *bool   `json:"supports_audio_output"`
	SupportsNativeStreaming      *bool   `json:"supports_native_streaming"`
	Source                       string  `json:"source"`
	DeprecationDate              string  `json:"deprecation_date"`
}

func (e *seedModelEntry) UnmarshalJSON(b []byte) error {
	type alias seedModelEntry
	var a alias
	if err := json.Unmarshal(b, &a); err != nil {
		return err
	}
	*e = seedModelEntry(a)

	var rawFields map[string]any
	if err := json.Unmarshal(b, &rawFields); err == nil {
		for k, v := range rawFields {
			if strings.HasSuffix(k, "_provider") || k == "provider" {
				if s, ok := v.(string); ok && s != "" {
					e.Provider = s
					break
				}
			}
		}
	}
	return nil
}

func main() {
	sourcePath := flag.String("source", "model_prices_and_context_window.json", "Path to source model definitions JSON")
	outPath := flag.String("out", "internal/modelcatalog/catalog.json.gz", "Path to output catalog.json.gz")
	checkMode := flag.Bool("check", false, "Validate embedded catalog and verified_overrides.json integrity without writing files")
	flag.Parse()

	if *checkMode {
		if err := runCatalogCheck(); err != nil {
			fmt.Fprintf(os.Stderr, "catalog-sync -check failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("catalog-sync -check PASS: %d callable models loaded and verified overrides valid.\n", catalog.Count())
		return
	}

	if err := runCatalogSync(*sourcePath, *outPath); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
}

func readScopedFile(path string) ([]byte, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(filepath.Dir(absPath))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return root.ReadFile(filepath.Base(absPath))
}

func runCatalogSync(sourcePath, outPath string) error {
	data, err := readScopedFile(sourcePath)
	if err != nil {
		return fmt.Errorf("failed to read source file: %w", err)
	}

	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(data, &rawMap); err != nil {
		return fmt.Errorf("failed to parse source JSON: %w", err)
	}

	catalogModels := buildCatalogFromRawMap(rawMap, time.Now().UTC())
	fmt.Printf("Normalized %d models from source.\n", len(catalogModels))

	compressedLen, rawLen, err := writeGzippedCatalog(outPath, catalogModels)
	if err != nil {
		return err
	}
	fmt.Printf("Successfully generated %s (%d bytes, compressed from %d bytes raw).\n", outPath, compressedLen, rawLen)
	return nil
}

func buildCatalogFromRawMap(rawMap map[string]json.RawMessage, now time.Time) map[string]*domain.GlobalModel {
	catalogModels := make(map[string]*domain.GlobalModel)
	imageVariantRates := make(map[string]map[string]int64)

	for rawKey, rawVal := range rawMap {
		if rawKey == "sample_spec" {
			continue
		}
		var entry seedModelEntry
		if err := json.Unmarshal(rawVal, &entry); err != nil {
			continue
		}
		if recordImagePriceVariant(imageVariantRates, rawKey, entry) {
			continue
		}
		gm := normalizeCatalogEntry(rawKey, entry, now)
		if gm == nil {
			continue
		}
		if existing, exists := catalogModels[gm.ID]; exists {
			if existing.InputCostMicrosPer1M == 0 && gm.InputCostMicrosPer1M > 0 {
				catalogModels[gm.ID] = gm
			}
			continue
		}
		catalogModels[gm.ID] = gm
	}

	mergeImageVariantRates(catalogModels, imageVariantRates, now)
	return catalogModels
}

func recordImagePriceVariant(imageVariantRates map[string]map[string]int64, rawKey string, entry seedModelEntry) bool {
	if entry.Mode != "image_generation" || entry.Provider == "" {
		return false
	}
	provider := config.NormalizeProvider(entry.Provider)
	modelName, rateKey, ok := parseImagePriceVariant(rawKey, provider)
	if !ok {
		return false
	}
	rate := int64(math.Round(math.Max(entry.InputCostPerImage, entry.OutputCostPerImage) * 1e6))
	if rate > 0 {
		globalID := fmt.Sprintf("%s/%s", provider, modelName)
		if imageVariantRates[globalID] == nil {
			imageVariantRates[globalID] = make(map[string]int64)
		}
		if rate > imageVariantRates[globalID][rateKey] {
			imageVariantRates[globalID][rateKey] = rate
		}
	}
	return true
}

var catalogQualityOrDimPrefixes = []string{
	"1024-x-", "512-x-", "1536-x-", "256-x-", "1792-x-",
	"max-x-max/", "hd/", "high/", "low/", "medium/", "standard/", "xhigh/", "max/",
}

func resolveCatalogProviderAndModel(rawKey string, entry seedModelEntry) (domain.ProviderType, string, bool) {
	isQualityOrDim := false
	for _, pfx := range catalogQualityOrDimPrefixes {
		if strings.HasPrefix(rawKey, pfx) {
			isQualityOrDim = true
			break
		}
	}

	var prov domain.ProviderType
	var bareModel string
	switch {
	case isQualityOrDim && entry.Provider != "":
		prov = config.NormalizeProvider(entry.Provider)
		bareModel = rawKey
	case strings.IndexByte(rawKey, '/') > 0:
		prov, bareModel = resolveSlashedCatalogKey(rawKey, entry.Provider)
	case entry.Provider != "":
		prov = config.NormalizeProvider(entry.Provider)
		bareModel = rawKey
	default:
		prov, bareModel, _ = config.ParseProviderModel(rawKey)
	}

	if prov == "" || !config.IsKnownProviderAlias(string(prov)) {
		return "", "", false
	}
	if bareModel == "" {
		bareModel = rawKey
	}
	return prov, bareModel, true
}

func resolveSlashedCatalogKey(rawKey, entryProvider string) (domain.ProviderType, string) {
	idx := strings.IndexByte(rawKey, '/')
	rawProv := rawKey[:idx]
	normKeyProv := config.NormalizeProvider(rawProv)
	if entryProvider == "" {
		return normKeyProv, rawKey[idx+1:]
	}
	entryProv := config.NormalizeProvider(entryProvider)
	if normKeyProv == entryProv || config.IsKnownProviderAlias(rawProv) {
		return entryProv, rawKey[idx+1:]
	}
	return entryProv, rawKey
}

type catalogModelPricing struct {
	inMicros         int64
	outMicros        int64
	cachedMicros     int64
	cacheWriteMicros int64
	reasoningMicros  int64
	imageBaseMicros  int64
	audioSTTMicros   int64
	audioTTSMicros   int64
	status           domain.PricingStatus
}

func computeCatalogModelPricing(entry seedModelEntry) catalogModelPricing {
	p := catalogModelPricing{
		inMicros:         int64(math.Round(entry.InputCostPerToken * 1e12)),
		outMicros:        int64(math.Round(entry.OutputCostPerToken * 1e12)),
		cachedMicros:     int64(math.Round(entry.CacheReadInputTokenCost * 1e12)),
		cacheWriteMicros: int64(math.Round(entry.CacheCreationInputTokenCost * 1e12)),
		reasoningMicros:  int64(math.Round(entry.OutputCostPerReasoningToken * 1e12)),
		status:           domain.PricingStatusUnknown,
	}
	if (entry.Mode == "image_generation" || entry.Mode == "image_edit") && (entry.InputCostPerImage > 0 || entry.OutputCostPerImage > 0) {
		p.imageBaseMicros = int64(math.Round(math.Max(entry.InputCostPerImage, entry.OutputCostPerImage) * 1e6))
	}
	if entry.Mode == "audio_transcription" {
		secRate := entry.InputCostPerSecond
		if secRate <= 0 {
			secRate = entry.InputCostPerAudioPerSecond
		}
		if secRate > 0 {
			p.audioSTTMicros = int64(math.Round(secRate * 1e6))
		}
	}
	if entry.Mode == "audio_speech" && entry.InputCostPerCharacter > 0 {
		p.audioTTSMicros = int64(math.Round(entry.InputCostPerCharacter * 1e9))
	}
	if p.inMicros == 0 && p.outMicros == 0 && p.imageBaseMicros == 0 && p.audioSTTMicros == 0 && p.audioTTSMicros == 0 {
		p.status = domain.PricingStatusUnrecorded
	}
	return p
}

func boolPtrToCapability(v *bool) domain.CapabilityState {
	if v == nil {
		return domain.CapabilityUnknown
	}
	if *v {
		return domain.CapabilitySupported
	}
	return domain.CapabilityUnsupported
}

func buildCatalogCapabilitiesAndOps(entry seedModelEntry) (domain.ModelCapabilities, []domain.OperationType) {
	caps := domain.ModelCapabilities{
		Tools:             boolPtrToCapability(entry.SupportsFunctionCalling),
		Streaming:         domain.CapabilitySupported,
		Vision:            boolPtrToCapability(entry.SupportsVision),
		Reasoning:         boolPtrToCapability(entry.SupportsReasoning),
		StructuredOutputs: boolPtrToCapability(entry.SupportsResponseSchema),
		Embeddings:        domain.CapabilityUnknown,
		Moderation:        domain.CapabilityUnknown,
		ImageGen:          domain.CapabilityUnknown,
		AudioSTT:          domain.CapabilityUnknown,
		AudioTTS:          domain.CapabilityUnknown,
		Batches:           domain.CapabilityUnknown,
		Realtime:          domain.CapabilityUnknown,
	}
	if entry.SupportsNativeStreaming != nil && !*entry.SupportsNativeStreaming {
		caps.Streaming = domain.CapabilityUnsupported
	}
	if entry.SupportsParallelFunctionCall != nil && *entry.SupportsParallelFunctionCall {
		caps.Tools = domain.CapabilitySupported
	}
	if entry.SupportsAudioInput != nil && *entry.SupportsAudioInput {
		caps.AudioSTT = domain.CapabilitySupported
	}
	if entry.SupportsAudioOutput != nil && *entry.SupportsAudioOutput {
		caps.AudioTTS = domain.CapabilitySupported
	}
	return applyCatalogModeOperations(entry.Mode, caps)
}

func applyCatalogModeOperations(mode string, caps domain.ModelCapabilities) (domain.ModelCapabilities, []domain.OperationType) {
	switch mode {
	case "chat", "":
		return caps, []domain.OperationType{domain.OperationChat}
	case "completion":
		return caps, []domain.OperationType{domain.OperationCompletion}
	case "responses":
		return caps, []domain.OperationType{domain.OperationChat, domain.OperationResponses}
	case "embedding":
		caps.Embeddings = domain.CapabilitySupported
		return caps, []domain.OperationType{domain.OperationEmbedding}
	case "moderation":
		caps.Moderation = domain.CapabilitySupported
		return caps, []domain.OperationType{domain.OperationModeration}
	case "image_generation":
		caps.ImageGen = domain.CapabilitySupported
		return caps, []domain.OperationType{domain.OperationImageGeneration}
	case "image_edit":
		caps.ImageGen = domain.CapabilitySupported
		return caps, []domain.OperationType{domain.OperationImageEdit}
	case "image_variation":
		return caps, []domain.OperationType{domain.OperationImageVariation}
	case "audio_transcription":
		caps.AudioSTT = domain.CapabilitySupported
		return caps, []domain.OperationType{domain.OperationAudioSTT}
	case "audio_speech":
		caps.AudioTTS = domain.CapabilitySupported
		return caps, []domain.OperationType{domain.OperationAudioTTS}
	case "realtime":
		caps.Realtime = domain.CapabilitySupported
		return caps, []domain.OperationType{domain.OperationRealtime}
	default:
		return caps, nil
	}
}

func normalizeCatalogEntry(rawKey string, entry seedModelEntry, now time.Time) *domain.GlobalModel {
	if entry.Mode == "rerank" {
		return nil
	}
	prov, bareModel, ok := resolveCatalogProviderAndModel(rawKey, entry)
	if !ok {
		return nil
	}
	maxIn := entry.MaxInputTokens
	if maxIn <= 0 {
		maxIn = entry.MaxTokens
	}
	if maxIn <= 0 {
		maxIn = 8192
	}
	maxOut := entry.MaxOutputTokens
	if maxOut <= 0 {
		maxOut = 4096
	}

	pricing := computeCatalogModelPricing(entry)
	caps, supportedOps := buildCatalogCapabilitiesAndOps(entry)
	var deprecationDate *time.Time
	if entry.DeprecationDate != "" {
		if dt, err := time.Parse("2006-01-02", entry.DeprecationDate); err == nil {
			deprecationDate = &dt
		}
	}
	supportsInference := entry.Mode == "chat" || entry.Mode == "completion" || entry.Mode == "responses" || entry.Mode == "embedding" || entry.Mode == ""

	return &domain.GlobalModel{
		ID:                           fmt.Sprintf("%s/%s", prov, bareModel),
		Provider:                     prov,
		ModelName:                    bareModel,
		DisplayName:                  fmt.Sprintf("%s (%s)", bareModel, strings.ToUpper(string(prov))),
		MaxInputTokens:               maxIn,
		MaxOutputTokens:              maxOut,
		Capabilities:                 caps,
		SupportedOperations:          supportedOps,
		SupportsStreaming:            caps.Streaming == domain.CapabilitySupported,
		SupportsTools:                caps.Tools == domain.CapabilitySupported,
		SupportsVision:               caps.Vision == domain.CapabilitySupported,
		SupportsReasoning:            caps.Reasoning == domain.CapabilitySupported,
		SupportsEmbeddings:           caps.Embeddings == domain.CapabilitySupported,
		SupportsInference:            supportsInference,
		InputCostMicrosPer1M:         pricing.inMicros,
		OutputCostMicrosPer1M:        pricing.outMicros,
		CachedInputCostMicrosPer1M:   pricing.cachedMicros,
		CacheWriteCostMicrosPer1M:    pricing.cacheWriteMicros,
		ReasoningCostMicrosPer1M:     pricing.reasoningMicros,
		ImageCostMicrosBase:          pricing.imageBaseMicros,
		AudioSTTCostMicrosPerSecond:  pricing.audioSTTMicros,
		AudioTTSCostMicrosPer1KChars: pricing.audioTTSMicros,
		PricingVersion:               1,
		PricingStatus:                pricing.status,
		PricingProvenanceSource:      "upstream-model-catalog-v1.1",
		PricingEffectiveDate:         "2026-01-01",
		LifecycleStatus:              domain.ModelStatusActive,
		DeprecationDate:              deprecationDate,
		DiscoveredAt:                 now,
		UpdatedAt:                    now,
	}
}

func mergeImageVariantRates(catalogModels map[string]*domain.GlobalModel, imageVariantRates map[string]map[string]int64, now time.Time) {
	for id, rates := range imageVariantRates {
		gm := catalogModels[id]
		if gm == nil {
			provider, modelName, _ := config.ParseProviderModel(id)
			gm = &domain.GlobalModel{
				ID:                      id,
				Provider:                provider,
				ModelName:               modelName,
				DisplayName:             fmt.Sprintf("%s (%s)", modelName, strings.ToUpper(string(provider))),
				MaxInputTokens:          8192,
				MaxOutputTokens:         4096,
				Capabilities:            domain.ModelCapabilities{ImageGen: domain.CapabilitySupported},
				SupportedOperations:     []domain.OperationType{domain.OperationImageGeneration},
				PricingVersion:          1,
				PricingStatus:           domain.PricingStatusUnknown,
				PricingProvenanceSource: "upstream-model-catalog-v1.1",
				PricingEffectiveDate:    "2026-01-01",
				LifecycleStatus:         domain.ModelStatusActive,
				DiscoveredAt:            now,
				UpdatedAt:               now,
			}
			catalogModels[id] = gm
		}
		if gm.ModalityPricingJSON == nil {
			gm.ModalityPricingJSON = make(map[string]any)
		}
		for key, rate := range rates {
			gm.ModalityPricingJSON[key] = rate
			if key == "standard_1024x1024" && gm.ImageCostMicrosBase == 0 {
				gm.ImageCostMicrosBase = rate
			}
			if key == "hd_1024x1024" && rate > gm.ImageCostMicrosHD {
				gm.ImageCostMicrosHD = rate
			}
		}
	}
}

func writeGzippedCatalog(outPath string, catalogModels map[string]*domain.GlobalModel) (int, int, error) {
	marshaled, err := json.Marshal(catalogModels)
	if err != nil {
		return 0, 0, fmt.Errorf("failed to marshal catalog JSON: %w", err)
	}
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(marshaled); err != nil {
		return 0, 0, fmt.Errorf("failed to gzip catalog: %w", err)
	}
	if err := gw.Close(); err != nil {
		return 0, 0, fmt.Errorf("failed to close gzip: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0755); err != nil { //nolint:gosec // generated catalog directory matches repo permissions
		return 0, 0, fmt.Errorf("failed to create out dir: %w", err)
	}
	if err := os.WriteFile(outPath, buf.Bytes(), 0644); err != nil { //nolint:gosec // generated embedded catalog asset is world-readable
		return 0, 0, fmt.Errorf("failed to write output file: %w", err)
	}
	return buf.Len(), len(marshaled), nil
}

func parseImagePriceVariant(rawKey string, provider domain.ProviderType) (modelName, rateKey string, ok bool) {
	var quality, size string
	var modelParts []string
	foundQualifier := false
	for i, part := range strings.Split(rawKey, "/") {
		lower := strings.ToLower(part)
		// Some upstream image keys prefix the model path with the provider alias
		// before the quality/size qualifiers (for example, fal_ai/low/...).
		// Remove that namespace so the normalized model ID matches the base row.
		if i == 0 && config.NormalizeProvider(part) == provider && config.IsKnownProviderAlias(part) {
			continue
		}
		switch lower {
		case "standard", "high", "medium", "low", "hd", "xhigh", "max":
			quality = lower
			foundQualifier = true
			continue
		}
		if lower == "max-x-max" || strings.Contains(lower, "-x-") {
			size = strings.ReplaceAll(lower, "-x-", "x")
			foundQualifier = true
			continue
		}
		if strings.HasSuffix(lower, "-steps") {
			foundQualifier = true
			continue
		}
		if foundQualifier && config.NormalizeProvider(part) == provider && config.IsKnownProviderAlias(part) {
			continue
		}
		modelParts = append(modelParts, part)
	}
	if !foundQualifier || size == "" || len(modelParts) == 0 {
		return "", "", false
	}
	if quality == "" {
		quality = "standard"
	}
	return strings.Join(modelParts, "/"), quality + "_" + size, true
}

func runCatalogCheck() error {
	overrides, err := catalog.VerifiedOverrides()
	if err != nil {
		return err
	}
	if len(overrides) == 0 {
		return errors.New("verified_overrides.json has no entries")
	}
	seenProviders := make(map[domain.ProviderType]bool)
	for _, ov := range overrides {
		if ov.ID == "" || ov.ModelName == "" {
			return fmt.Errorf("override missing id or model_name: %+v", ov)
		}
		if !catalog.IsCallableProvider(ov.Provider) {
			return fmt.Errorf("override %s references unsupported provider %q", ov.ID, ov.Provider)
		}
		if !strings.HasPrefix(ov.SourceURL, "https://") {
			return fmt.Errorf("override %s missing https:// source_url (%q)", ov.ID, ov.SourceURL)
		}
		if _, err := time.Parse("2006-01-02", ov.EffectiveDate); err != nil {
			return fmt.Errorf("override %s has invalid effective_date %q: %w", ov.ID, ov.EffectiveDate, err)
		}
		if ov.InputCostMicrosPer1M < 0 || ov.OutputCostMicrosPer1M < 0 {
			return fmt.Errorf("override %s has negative micro-dollar rate", ov.ID)
		}
		gm, ok := catalog.Lookup(ov.ID)
		if !ok || gm == nil {
			return fmt.Errorf("override %s not found in loaded catalog", ov.ID)
		}
		if gm.PricingStatus != domain.PricingStatusVerified {
			return fmt.Errorf("override %s expected verified status, got %q", ov.ID, gm.PricingStatus)
		}
		seenProviders[ov.Provider] = true
	}
	for _, p := range domain.AllProviders() {
		if !seenProviders[p] {
			return fmt.Errorf("missing verified override baseline for provider %q", p)
		}
	}
	return nil
}
