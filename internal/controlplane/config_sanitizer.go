package controlplane

import (
	"fmt"
	"net/url"
	"reflect"
	"strings"
	"time"
	"unicode"

	"github.com/goroute-ai/ai-gateway-go/internal/config"
)

const redactedPlaceholder = "[REDACTED]"

var durationType = reflect.TypeFor[time.Duration]()

// RedactSecret replaces non-empty secret strings with a redaction marker.
func RedactSecret(val string) string {
	if strings.TrimSpace(val) == "" {
		return ""
	}
	return redactedPlaceholder
}

// RedactURLPassword strips userinfo passwords, query strings, and fragments from URLs.
func RedactURLPassword(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return redactedPlaceholder
	}
	if u.User != nil {
		u.User = url.User("REDACTED")
	}
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	return u.String()
}

// RedactURLPasswordSlice redacts URL credentials across every entry in a slice.
func RedactURLPasswordSlice(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	out := make([]string, len(raw))
	for i, s := range raw {
		out[i] = RedactURLPassword(s)
	}
	return out
}

// RedactURLPasswordMap redacts URL credentials across every value in a string map.
func RedactURLPasswordMap(raw map[string]string) map[string]string {
	if len(raw) == 0 {
		return nil
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		out[k] = RedactURLPassword(v)
	}
	return out
}

// RedactHeaders returns a shallow copy of headers with every value replaced by a redaction marker.
func RedactHeaders(headers map[string]string) map[string]string {
	if len(headers) == 0 {
		return nil
	}
	out := make(map[string]string, len(headers))
	for k := range headers {
		out[k] = redactedPlaceholder
	}
	return out
}

// SanitizeStruct walks an arbitrary struct recursively using reflection, honoring
// declarative `redact:"secret|url|omit"` tags and formatting time.Duration values
// as strings. Field keys are derived from `yaml` tags, falling back to `json` tags
// and snake_case field names.
func SanitizeStruct(v any) map[string]any {
	if v == nil {
		return map[string]any{}
	}
	rv := reflect.ValueOf(v)
	for rv.Kind() == reflect.Pointer {
		if rv.IsNil() {
			return map[string]any{}
		}
		rv = rv.Elem()
	}
	if rv.Kind() != reflect.Struct {
		return map[string]any{}
	}
	return sanitizeStructValue(rv)
}

func sanitizeStructValue(rv reflect.Value) map[string]any {
	rt := rv.Type()
	out := make(map[string]any, rt.NumField())
	for i := range rt.NumField() {
		sf := rt.Field(i)
		if !sf.IsExported() {
			continue
		}
		tag := sf.Tag.Get("redact")
		if tag == "omit" {
			continue
		}
		key := fieldOutputKey(sf)
		if key == "-" {
			continue
		}
		fv := rv.Field(i)
		out[key] = sanitizeFieldValue(fv, tag)
	}
	return out
}

func sanitizeFieldValue(fv reflect.Value, redactTag string) any {
	switch redactTag {
	case "secret":
		return applySecretRedaction(fv)
	case "url":
		return applyURLRedaction(fv)
	default:
		return sanitizeUntaggedValue(fv)
	}
}

func derefReflectValue(fv reflect.Value) (reflect.Value, bool) {
	if !fv.IsValid() {
		return fv, false
	}
	for fv.Kind() == reflect.Pointer {
		if fv.IsNil() {
			return fv, false
		}
		fv = fv.Elem()
	}
	return fv, true
}

func applySecretRedaction(fv reflect.Value) any {
	fv, ok := derefReflectValue(fv)
	if !ok {
		return nil
	}
	switch fv.Kind() {
	case reflect.String:
		return RedactSecret(fv.String())
	case reflect.Map:
		if m, ok := reflect.TypeAssert[map[string]string](fv); ok {
			return RedactHeaders(m)
		}
		if fv.Len() == 0 {
			return nil
		}
		return redactedPlaceholder
	case reflect.Slice:
		if fv.Len() == 0 {
			return nil
		}
		out := make([]string, fv.Len())
		for i := range out {
			out[i] = redactedPlaceholder
		}
		return out
	default:
		if fv.IsZero() {
			return nil
		}
		return redactedPlaceholder
	}
}

func applyURLRedaction(fv reflect.Value) any {
	fv, ok := derefReflectValue(fv)
	if !ok {
		return ""
	}
	switch fv.Kind() {
	case reflect.String:
		return RedactURLPassword(fv.String())
	case reflect.Slice:
		if s, ok := reflect.TypeAssert[[]string](fv); ok {
			return RedactURLPasswordSlice(s)
		}
		return nil
	case reflect.Map:
		if m, ok := reflect.TypeAssert[map[string]string](fv); ok {
			return RedactURLPasswordMap(m)
		}
		return nil
	default:
		if fv.IsZero() {
			return ""
		}
		return redactedPlaceholder
	}
}

func sanitizeUntaggedValue(fv reflect.Value) any {
	if !fv.IsValid() {
		return nil
	}
	if fv.Type() == durationType {
		return fv.Interface().(time.Duration).String()
	}
	switch fv.Kind() {
	case reflect.Pointer, reflect.Interface:
		if fv.IsNil() {
			return nil
		}
		return sanitizeUntaggedValue(fv.Elem())
	case reflect.Struct:
		return sanitizeStructValue(fv)
	case reflect.Slice:
		return sanitizeSliceValue(fv)
	case reflect.Map:
		return sanitizeMapValue(fv)
	default:
		return fv.Interface()
	}
}

func needsRecursiveSanitization(rt reflect.Type) bool {
	for rt.Kind() == reflect.Pointer {
		rt = rt.Elem()
	}
	if rt == durationType {
		return true
	}
	switch rt.Kind() {
	case reflect.Struct, reflect.Interface:
		return true
	case reflect.Slice, reflect.Array, reflect.Map:
		return needsRecursiveSanitization(rt.Elem())
	default:
		return false
	}
}

func sanitizeMapValue(fv reflect.Value) any {
	if fv.IsNil() {
		return nil
	}
	if !needsRecursiveSanitization(fv.Type().Elem()) {
		return fv.Interface()
	}
	out := make(map[string]any, fv.Len())
	iter := fv.MapRange()
	for iter.Next() {
		out[formatMapKey(iter.Key())] = sanitizeUntaggedValue(iter.Value())
	}
	return out
}

func formatMapKey(k reflect.Value) string {
	if k.Kind() == reflect.String {
		return k.String()
	}
	return fmt.Sprint(k.Interface())
}

func sanitizeSliceValue(fv reflect.Value) any {
	if fv.IsNil() {
		return nil
	}
	rawElem := fv.Type().Elem()
	if rawElem == durationType {
		out := make([]string, fv.Len())
		for i := range fv.Len() {
			out[i] = fv.Index(i).Interface().(time.Duration).String()
		}
		return out
	}
	derefElem := rawElem
	for derefElem.Kind() == reflect.Pointer {
		derefElem = derefElem.Elem()
	}
	if derefElem.Kind() == reflect.Struct && derefElem != durationType {
		return sanitizeStructSlice(fv)
	}
	if !needsRecursiveSanitization(rawElem) {
		return fv.Interface()
	}
	out := make([]any, fv.Len())
	for i := range fv.Len() {
		out[i] = sanitizeUntaggedValue(fv.Index(i))
	}
	return out
}

func sanitizeStructSlice(fv reflect.Value) []map[string]any {
	out := make([]map[string]any, 0, fv.Len())
	for i := range fv.Len() {
		elem, ok := derefReflectValue(fv.Index(i))
		if ok && elem.Kind() == reflect.Struct {
			out = append(out, sanitizeStructValue(elem))
		}
	}
	return out
}

func fieldOutputKey(sf reflect.StructField) string {
	for _, tagName := range []string{"yaml", "json"} {
		raw := sf.Tag.Get(tagName)
		if raw == "" {
			continue
		}
		name, _, _ := strings.Cut(raw, ",")
		if name != "" {
			return name
		}
	}
	return camelToSnake(sf.Name)
}

func camelToSnake(s string) string {
	var b strings.Builder
	runes := []rune(s)
	for i, r := range runes {
		if unicode.IsUpper(r) && i > 0 {
			prev := runes[i-1]
			nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || nextLower {
				b.WriteByte('_')
			}
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

// SanitizeRuntimeConfig converts cfg into a redacted map suitable for
// GET /admin/v1/config using declarative `redact` struct tags plus derived
// runtime defaults (such as resolved OTel signal settings and key counts).
func SanitizeRuntimeConfig(cfg *config.Config) map[string]any {
	if cfg == nil {
		return map[string]any{}
	}
	out := SanitizeStruct(cfg)
	enrichSanitizedSecurity(out, cfg)
	enrichSanitizedHealthAndStorage(out, cfg)
	enrichSanitizedAuth(out, cfg)
	enrichSanitizedGuardrails(out, cfg)
	enrichSanitizedOTelAndTracing(out, cfg)
	ensureNonNilSliceMaps(out, "model_list")
	return out
}

func enrichSanitizedSecurity(out map[string]any, cfg *config.Config) {
	secMap, ok := out["security"].(map[string]any)
	if !ok {
		return
	}
	if netMap, hasNet := secMap["network"].(map[string]any); hasNet {
		if outbound, ok := netMap["outbound_ssrf"]; ok {
			secMap["outbound_ssrf"] = outbound
		}
		if inbound, ok := netMap["inbound_caller"]; ok {
			secMap["inbound_caller"] = inbound
		}
		delete(secMap, "network")
	}
	secMap["strict_scim_roles"] = cfg.Security.IsStrictSCIMRoles()
	secMap["vault"] = map[string]any{
		"allow_legacy_aad_fallback": cfg.Security.Vault.AllowLegacyAADFallbackEnabled(),
	}
}

func enrichSanitizedHealthAndStorage(out map[string]any, cfg *config.Config) {
	if healthMap, ok := out["health"].(map[string]any); ok {
		healthMap["probe_enabled"] = cfg.Health.IsProbeEnabled()
	}
	if storageMap, ok := out["storage"].(map[string]any); ok {
		storageMap["auto_migrate"] = cfg.AutoMigrateEnabled()
	}
}

func enrichSanitizedAuth(out map[string]any, cfg *config.Config) {
	authMap, ok := out["auth"].(map[string]any)
	if !ok {
		return
	}
	authMap["previous_master_encryption_keys_cnt"] = len(cfg.Auth.PreviousMasterEncryptionKeys)
	authMap["jit_require_membership"] = cfg.Auth.JITRequireMembershipEnabled()
	ensureNonNilSliceMaps(authMap, "sso_providers", "oidc_issuers")
}

func enrichSanitizedGuardrails(out map[string]any, cfg *config.Config) {
	grMap, ok := out["guardrails"].(map[string]any)
	if !ok {
		return
	}
	defs := make([]map[string]any, 0, len(cfg.Guardrails.Definitions))
	rawDefs, _ := grMap["definitions"].([]map[string]any)
	for i, def := range cfg.Guardrails.Definitions {
		var entry map[string]any
		if i < len(rawDefs) && rawDefs[i] != nil {
			entry = rawDefs[i]
		} else {
			entry = SanitizeStruct(def)
		}
		enabled := true
		if def.Enabled != nil {
			enabled = *def.Enabled
		}
		entry["enabled"] = enabled
		entry["has_secrets"] = len(def.Secrets) > 0
		defs = append(defs, entry)
	}
	grMap["definitions"] = defs
}

func enrichSanitizedOTelAndTracing(out map[string]any, cfg *config.Config) {
	otelCfg := cfg.OTel
	if otelMap, ok := out["otel"].(map[string]any); ok {
		otelMap["timeout"] = otelCfg.ResolvedTimeout(0).String()
		otelMap["compression"] = otelCfg.ResolvedCompression("")
		if traces, ok := otelMap["traces"].(map[string]any); ok {
			traces["enabled"] = otelCfg.TracesEnabled()
			traces["timeout"] = otelCfg.ResolvedTimeout(otelCfg.Traces.Timeout).String()
			traces["compression"] = otelCfg.ResolvedCompression(otelCfg.Traces.Compression)
		}
		if metrics, ok := otelMap["metrics"].(map[string]any); ok {
			metrics["enabled"] = otelCfg.MetricsEnabled()
			metrics["timeout"] = otelCfg.ResolvedTimeout(otelCfg.Metrics.Timeout).String()
			metrics["compression"] = otelCfg.ResolvedCompression(otelCfg.Metrics.Compression)
		}
		if logs, ok := otelMap["logs"].(map[string]any); ok {
			logs["enabled"] = otelCfg.LogsEnabled()
			logs["timeout"] = otelCfg.ResolvedTimeout(otelCfg.Logs.Timeout).String()
			logs["compression"] = otelCfg.ResolvedCompression(otelCfg.Logs.Compression)
			logs["min_level"] = otelCfg.ResolvedLogsMinLevel()
			logs["sample_ratio"] = otelCfg.ResolvedLogsSampleRatio()
		}
	}
	out["tracing"] = map[string]any{
		"enabled":       otelCfg.TracesEnabled(),
		"otlp_endpoint": RedactURLPassword(otelCfg.ResolvedTracesEndpoint()),
		"service_name":  otelCfg.ServiceName,
		"headers":       RedactHeaders(otelCfg.Headers),
	}
}

func ensureNonNilSliceMaps(m map[string]any, keys ...string) {
	for _, k := range keys {
		if v, exists := m[k]; !exists || v == nil {
			m[k] = []map[string]any{}
		}
	}
}
