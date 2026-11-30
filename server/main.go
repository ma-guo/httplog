package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// version is set at build time: -ldflags "-X main.version=v0.1.0".
var version = "dev"

// All HTTP endpoints live under the /record prefix.
const (
	apiPrefix  = "/record"
	uploadPath = apiPrefix + "/upload"
	healthPath = apiPrefix + "/healthz"
)

func main() {
	configPath := flag.String("config", "config.yaml", "YAML 配置文件路径")
	showVersion := flag.Bool("version", false, "打印版本后退出")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}

	logger := log.New(os.Stdout, "", log.LstdFlags)
	cfg, err := loadConfig(*configPath)
	if err != nil {
		logger.Fatalf("启动失败: %v", err)
	}
	if err := os.MkdirAll(cfg.SaveDir, dirPerm); err != nil {
		logger.Fatalf("创建保存目录 %s 失败: %v", cfg.SaveDir, err)
	}

	mux := newMux(&uploadHandler{
		token:          cfg.BearerToken,
		dir:            cfg.SaveDir,
		log:            logger,
		trustedProxies: cfg.trustedNets,
	})

	srv := &http.Server{
		Addr:              fmt.Sprintf(":%d", cfg.Port),
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	logger.Printf("Httplog 上报服务 %s 监听 :%d，保存目录 %s（Bearer 认证已启用）", version, cfg.Port, cfg.SaveDir)
	logger.Print("支持的 API：")
	logger.Printf("  POST %-16s 上传日志（multipart/form-data，字段 files）", uploadPath)
	logger.Printf("  GET  %-16s 健康检查（无需认证）", healthPath)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Fatalf("监听失败: %v", err)
	}
	logger.Print("上报服务已停止")
}

func newMux(upload *uploadHandler) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc(healthPath, handleHealth)
	mux.Handle(uploadPath, upload)
	return mux
}

func handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "只接受 GET", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if r.Method == http.MethodGet {
		_, _ = io.WriteString(w, "ok")
	}
}
