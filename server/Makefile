GO       ?= go
BINARY   := httplog-server
CONFIG   ?= config.yaml
VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS  := -s -w -X main.version=$(VERSION)

BIN_DIR  := bin
DIST_DIR := dist

.PHONY: help build run test test-race vet fmt tidy check build-linux build-linux-amd64 build-linux-arm64 clean

help: ## 显示可用命令
	@echo "Httplog 上报服务"
	@echo ""
	@echo "  make build              编译本机二进制到 $(BIN_DIR)/$(BINARY)"
	@echo "  make run                用 $(CONFIG) 运行（go run）"
	@echo "  make test               运行测试"
	@echo "  make test-race          运行测试（-race）"
	@echo "  make check              vet + test"
	@echo "  make build-linux        交叉编译 Linux amd64 / arm64 静态二进制"
	@echo "  make clean              清理 $(BIN_DIR)/ 与 $(DIST_DIR)/"
	@echo ""
	@echo "VERSION 默认取 git describe，可用 make build VERSION=v0.1.0 覆盖。"

build: ## 编译当前平台
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(BINARY) .

run: ## 使用本地配置运行
	$(GO) run -ldflags "$(LDFLAGS)" . -config $(CONFIG)

test: ## 运行测试
	$(GO) test ./...

test-race: ## 运行测试（含竞态检测）
	$(GO) test -race ./...

vet: ## 静态检查
	$(GO) vet ./...

fmt: ## 格式化代码
	gofmt -w .

tidy: ## 整理 go.mod / go.sum
	$(GO) mod tidy

check: vet test ## 提交前检查

build-linux: build-linux-amd64 build-linux-arm64 ## 交叉编译 Linux（amd64 + arm64）

build-linux-amd64: ## 交叉编译 Linux amd64
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY)-linux-amd64 .

build-linux-arm64: ## 交叉编译 Linux arm64
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY)-linux-arm64 .

clean: ## 清理构建产物
	rm -rf $(BIN_DIR) $(DIST_DIR)
