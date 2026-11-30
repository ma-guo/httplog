package config

import (
	"encoding/json"
	"fmt"

	"gopkg.in/yaml.v3"
)

// MarshalYAML renders the configuration as YAML. The JSON tags define the
// field names, so exported files keep the same keys as config.json.
func MarshalYAML(cfg Config) ([]byte, error) {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, err
	}
	return yaml.Marshal(obj)
}

// ParseYAML reads a YAML settings file. Missing fields keep their defaults,
// and the result is normalized like a config loaded from disk.
func ParseYAML(data []byte) (Config, error) {
	var obj map[string]any
	if err := yaml.Unmarshal(data, &obj); err != nil {
		return Default(), fmt.Errorf("解析 YAML 失败: %w", err)
	}
	if obj == nil {
		return Default(), fmt.Errorf("YAML 内容为空")
	}
	raw, err := json.Marshal(obj)
	if err != nil {
		return Default(), fmt.Errorf("解析 YAML 失败: %w", err)
	}
	cfg := Default()
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return Default(), fmt.Errorf("YAML 字段与设置不匹配: %w", err)
	}
	normalize(&cfg)
	return cfg, nil
}
