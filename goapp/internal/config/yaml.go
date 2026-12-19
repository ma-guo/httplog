package config

import (
	"encoding/json"
	"fmt"

	"gopkg.in/yaml.v3"
)

// MarshalYAML 把配置渲染为 YAML。字段名由 JSON tag 决定，
// 导出的文件因此与 config.json 使用相同的键。
func MarshalYAML(cfg Config) ([]byte, error) {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, err
	}
	// CA 目录与机器相关：不要把它写进设置文件。
	delete(obj, "sslCaDir")
	return yaml.Marshal(obj)
}

// ParseYAML 读取 YAML 设置文件。缺失字段保留默认值，
// 结果与从磁盘加载的配置一样会做归一化。
func ParseYAML(data []byte) (Config, error) {
	var obj map[string]any
	if err := yaml.Unmarshal(data, &obj); err != nil {
		return Default(), fmt.Errorf("解析 YAML 失败: %w", err)
	}
	if obj == nil {
		return Default(), fmt.Errorf("YAML 内容为空")
	}
	// 导入的文件不能改变当前机器的 CA 目录，
	// 即使它们来自会写入该字段的旧版本。
	delete(obj, "sslCaDir")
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
