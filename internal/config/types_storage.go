package config

import (
	"strings"
	"time"
)

// LegacyDatabaseConfig is the deprecated top-level database: YAML compatibility block.
type LegacyDatabaseConfig struct {
	URL string `yaml:"url" redact:"url"`
	DSN string `yaml:"dsn" redact:"url"`
}

// LegacyRedisConfig is the deprecated top-level redis: YAML compatibility block.
type LegacyRedisConfig struct {
	URL   string   `yaml:"url" redact:"url"`
	Addr  string   `yaml:"addr" redact:"url"`
	Addrs []string `yaml:"addrs" redact:"url"`
}

// RDSIAMConfig configures AWS RDS IAM database authentication (ambient cloud IAM remains opt-in).
type RDSIAMConfig struct {
	Enabled         bool   `yaml:"enabled"`
	Region          string `yaml:"region"`
	AccessKeyID     string `yaml:"access_key_id,omitempty" redact:"secret"`
	SecretAccessKey string `yaml:"secret_access_key,omitempty" redact:"secret"`
	SessionToken    string `yaml:"session_token,omitempty" redact:"secret"`
	RoleARN         string `yaml:"role_arn,omitempty"`
	WebIdentityFile string `yaml:"web_identity_token_file,omitempty"`
}

// StorageConfig configures the primary metadata repository (memory or postgres) and Redis state fabric.
type StorageConfig struct {
	Mode                          string         `yaml:"mode"` // "memory" or "postgres"
	AllowUnsafeMemoryInProduction bool           `yaml:"allow_unsafe_memory_in_production"`
	AllowInsecurePostgresTLS      bool           `yaml:"allow_insecure_postgres_tls"`
	PostgresDSN                   string         `yaml:"postgres_dsn" redact:"url"`
	RDSIAM                        RDSIAMConfig   `yaml:"rds_iam,omitempty"`
	RedisAddr                     string         `yaml:"redis_addr" redact:"url"`
	RedisAddrs                    []string       `yaml:"redis_addrs" redact:"url"`
	RedisMasterName               string         `yaml:"redis_master_name"`
	RedisPass                     string         `yaml:"redis_pass" redact:"secret"`
	RedisDB                       int            `yaml:"redis_db"`
	RedisTLS                      RedisTLSConfig `yaml:"redis_tls,omitempty"`
	AllowInsecureRedisTLS         bool           `yaml:"allow_insecure_redis_tls"`
	AutoMigrate                   *bool          `yaml:"auto_migrate,omitempty"`
}

// RedisTLSConfig configures verified TLS (optionally mutual TLS) for the Redis state fabric.
type RedisTLSConfig struct {
	Enabled    bool   `yaml:"enabled"`
	CAFile     string `yaml:"ca_file,omitempty"`
	CertFile   string `yaml:"cert_file,omitempty"`
	KeyFile    string `yaml:"key_file,omitempty"`
	ServerName string `yaml:"server_name,omitempty"`
}

// AutoMigrateEnabled reports whether startup schema migrations should run.
// It defaults to true in development/test and false in every other environment.
func (c *Config) AutoMigrateEnabled() bool {
	if c == nil {
		return false
	}
	if c.Storage.AutoMigrate != nil {
		return *c.Storage.AutoMigrate
	}
	return !c.isNonDevEnvironment()
}

// RedisConfigured reports whether the Redis state fabric was explicitly
// configured (YAML, env, legacy block, custom address, or TLS options). The
// built-in localhost default alone does not count, so production never silently
// connects to a plaintext local Redis.
func (c *Config) RedisConfigured() bool {
	if c == nil {
		return false
	}
	if c.storageRedisExplicit || c.Storage.RedisTLS.Enabled || len(c.Storage.RedisAddrs) > 0 {
		return true
	}
	addr := strings.TrimSpace(c.Storage.RedisAddr)
	return addr != "" && addr != Default().Storage.RedisAddr
}

// Supported response cache backend types and RediSearch vector algorithms.
const (
	CacheTypeLocal         = "local"
	CacheTypeRedis         = "redis"
	CacheTypeRedisSemantic = "redis-semantic"

	VectorAlgorithmHNSW = "HNSW"
	VectorAlgorithmFLAT = "FLAT"
)

// SemanticCacheConfig configures Redis Vector Similarity Search semantic caching.
type SemanticCacheConfig struct {
	EmbeddingModel      string        `yaml:"embedding_model" json:"embedding_model"`
	SimilarityThreshold float64       `yaml:"similarity_threshold" json:"similarity_threshold"`
	IndexName           string        `yaml:"index_name" json:"index_name"`
	VectorAlgorithm     string        `yaml:"vector_algorithm" json:"vector_algorithm"`
	EmbeddingTimeout    time.Duration `yaml:"embedding_timeout" json:"embedding_timeout"`
	MaxMessages         int           `yaml:"max_messages" json:"max_messages"`
	MaxInputChars       int           `yaml:"max_input_chars" json:"max_input_chars"`
}

// CacheConfig configures single-backend response caching ("local", "redis", or "redis-semantic").
type CacheConfig struct {
	Enabled               bool                `yaml:"enabled" json:"enabled"`
	Type                  string              `yaml:"type" json:"type"`
	DefaultTTL            time.Duration       `yaml:"default_ttl" json:"default_ttl"`
	Namespace             string              `yaml:"namespace" json:"namespace"`
	MaxEntries            int                 `yaml:"max_entries" json:"max_entries"`
	MaxL1Entries          int                 `yaml:"max_l1_entries,omitempty" json:"-" redact:"omit"` // Silent deprecated YAML alias for MaxEntries
	MaxItemBytes          int                 `yaml:"max_item_bytes" json:"max_item_bytes"`
	MaxBytes              int64               `yaml:"max_bytes" json:"max_bytes"`
	ExcludedCallTypes     []string            `yaml:"excluded_call_types,omitempty" json:"excluded_call_types,omitempty"`
	RedisAddr             string              `yaml:"redis_addr,omitempty" json:"redis_addr,omitempty" redact:"url"`
	RedisAddrs            []string            `yaml:"redis_addrs,omitempty" json:"redis_addrs,omitempty" redact:"url"`
	RedisMasterName       string              `yaml:"redis_master_name,omitempty" json:"redis_master_name,omitempty"`
	RedisPass             string              `yaml:"redis_pass,omitempty" json:"-" redact:"secret"`
	RedisDB               int                 `yaml:"redis_db,omitempty" json:"redis_db,omitempty"`
	RedisTLS              bool                `yaml:"redis_tls,omitempty" json:"redis_tls,omitempty"`
	RedisTLSCAFile        string              `yaml:"redis_tls_ca_file,omitempty" json:"redis_tls_ca_file,omitempty"`
	RedisTLSCertFile      string              `yaml:"redis_tls_cert_file,omitempty" json:"redis_tls_cert_file,omitempty"`
	RedisTLSKeyFile       string              `yaml:"redis_tls_key_file,omitempty" json:"redis_tls_key_file,omitempty"`
	RedisTLSServerName    string              `yaml:"redis_tls_server_name,omitempty" json:"redis_tls_server_name,omitempty"`
	AllowInsecureRedisTLS bool                `yaml:"allow_insecure_redis_tls,omitempty" json:"allow_insecure_redis_tls,omitempty"`
	Semantic              SemanticCacheConfig `yaml:"semantic,omitempty" json:"semantic,omitzero"`
}
