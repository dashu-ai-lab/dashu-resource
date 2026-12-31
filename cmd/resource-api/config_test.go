package main

import (
	"testing"

	"github.com/dashu-ai-lab/dashu-resource/internal/platform/specconst"
)

// completeConfig 只含测试用字段名称，不包含任何真实 DSN、证书或秘密值。
func completeConfig() Config {
	return Config{
		Environment: "test", ListenAddr: "127.0.0.1:18080",
		AudienceRegistry: "registry-ref", AuthorityDir: "authority-ref",
		MTLSCert: "cert-ref", MTLSKey: "key-ref", MTLSCA: "ca-ref", SecretRef: "secret-ref",
		CatalogDSN: "catalog-dsn", CatalogRole: "catalog-reader", CatalogPin: "catalog-pin",
		DeliveryDSN: "delivery-dsn", DeliveryRole: "delivery-reader", DeliveryPin: "delivery-pin",
	}
}

func TestValidateRejectsIncompleteConfig(t *testing.T) {
	// 表驱动：缺任一强制项、两库 DSN／角色／证书固定值相同都必须拒绝启动。
	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"缺环境", func(c *Config) { c.Environment = "" }},
		{"缺监听", func(c *Config) { c.ListenAddr = "" }},
		{"缺受众与动作登记", func(c *Config) { c.AudienceRegistry = "" }},
		{"缺权威目录", func(c *Config) { c.AuthorityDir = "" }},
		{"缺 mTLS 证书", func(c *Config) { c.MTLSCert = "" }},
		{"缺 mTLS 私钥", func(c *Config) { c.MTLSKey = "" }},
		{"缺 CA", func(c *Config) { c.MTLSCA = "" }},
		{"缺秘密引用", func(c *Config) { c.SecretRef = "" }},
		{"缺目录库 DSN", func(c *Config) { c.CatalogDSN = "" }},
		{"缺发布库 DSN", func(c *Config) { c.DeliveryDSN = "" }},
		{"缺目录库角色", func(c *Config) { c.CatalogRole = "" }},
		{"缺发布库角色", func(c *Config) { c.DeliveryRole = "" }},
		{"两库 DSN 相同", func(c *Config) { c.DeliveryDSN = c.CatalogDSN }},
		{"两库角色相同", func(c *Config) { c.DeliveryRole = c.CatalogRole }},
		{"证书固定值相同", func(c *Config) { c.DeliveryPin = c.CatalogPin }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := completeConfig()
			tc.mutate(&cfg)
			err := cfg.Validate()
			if err == nil {
				t.Fatal("非法配置未被拒绝")
			}
			code := specconst.CodeOf(err)
			if !specconst.Registered(code) {
				t.Fatalf("启动错误未使用已登记码: %d", code)
			}
			if len(cfg.MissingFields()) == 0 {
				t.Fatal("拒绝原因未登记缺失字段")
			}
		})
	}
}

func TestCompleteConfigValidates(t *testing.T) {
	// 表驱动：完整配置通过校验，且 Load 不读取任何候选开关或测试夹具。
	cases := []struct {
		name string
		cfg  Config
	}{
		{"直接构造", completeConfig()},
		{"环境装入", Load(func(key string) string {
			return map[string]string{
				"RESOURCE_ENVIRONMENT": "test", "RESOURCE_PRIVATE_LISTEN": "127.0.0.1:18080",
				"RESOURCE_AUDIENCE_REGISTRY": "registry-ref", "RESOURCE_AUTHORITY_DIR": "authority-ref",
				"RESOURCE_MTLS_CERT": "cert-ref", "RESOURCE_MTLS_KEY": "key-ref",
				"RESOURCE_MTLS_CA": "ca-ref", "RESOURCE_SECRET_REF": "secret-ref",
				"RESOURCE_CATALOG_POSTGRES_DSN":  "catalog-dsn",
				"RESOURCE_CATALOG_ROLE":          "catalog-reader",
				"RESOURCE_CATALOG_PIN":           "catalog-pin",
				"RESOURCE_DELIVERY_POSTGRES_DSN": "delivery-dsn",
				"RESOURCE_DELIVERY_ROLE":         "delivery-reader",
				"RESOURCE_DELIVERY_PIN":          "delivery-pin",
			}[key]
		})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.cfg.Validate(); err != nil {
				t.Fatalf("完整配置被拒绝: %v", err)
			}
		})
	}
}
