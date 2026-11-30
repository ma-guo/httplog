package main

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"log"
	"math"

	"github.com/egoist/mygo"

	"github.com/ma-guo/ec-recorder/internal/model"
)

var (
	trayIconActive   = makeTrayIcon(true)
	trayIconDisabled = makeTrayIcon(false)
)

// makeTrayIcon draws the menu bar icon: a rounded app tile with three log
// lines. It is green while the proxy runs and muted gray while it is stopped.
func makeTrayIcon(active bool) []byte {
	const size = 32
	img := image.NewRGBA(image.Rect(0, 0, size, size))

	tile := color.RGBA{R: 122, G: 130, B: 144, A: 230}
	line := color.RGBA{R: 255, G: 255, B: 255, A: 210}
	if active {
		tile = color.RGBA{R: 47, G: 179, B: 123, A: 255}
		line = color.RGBA{R: 255, G: 255, B: 255, A: 245}
	}

	fillRoundRect(img, 2.5, 2.5, 29.5, 29.5, 8, tile)
	fillRoundRect(img, 8.5, 9.5, 23.5, 12.5, 1.5, line)
	fillRoundRect(img, 8.5, 14.5, 20.5, 17.5, 1.5, line)
	fillRoundRect(img, 8.5, 19.5, 22.0, 22.5, 1.5, line)

	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil
	}
	return buf.Bytes()
}

// fillRoundRect draws an anti-aliased rounded rectangle.
func fillRoundRect(img *image.RGBA, x0, y0, x1, y1, r float64, c color.RGBA) {
	b := img.Bounds()
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			a := roundRectCoverage(float64(x)+0.5, float64(y)+0.5, x0, y0, x1, y1, r)
			if a <= 0 {
				continue
			}
			blend(img, x, y, c, a)
		}
	}
}

// roundRectCoverage returns how much of a pixel lies inside the shape, using a
// signed distance field for a smooth one-pixel edge.
func roundRectCoverage(px, py, x0, y0, x1, y1, r float64) float64 {
	cx, cy := (x0+x1)/2, (y0+y1)/2
	hx, hy := (x1-x0)/2-r, (y1-y0)/2-r
	dx := math.Abs(px-cx) - hx
	dy := math.Abs(py-cy) - hy
	d := math.Hypot(math.Max(dx, 0), math.Max(dy, 0)) + math.Min(math.Max(dx, dy), 0) - r
	return math.Max(0, math.Min(1, 0.5-d))
}

// blend composites c over the pixel with source-over alpha.
func blend(img *image.RGBA, x, y int, c color.RGBA, coverage float64) {
	i := img.PixOffset(x, y)
	sa := float64(c.A) / 255 * coverage
	if sa <= 0 {
		return
	}
	da := float64(img.Pix[i+3]) / 255
	oa := sa + da*(1-sa)
	if oa <= 0 {
		return
	}
	img.Pix[i+0] = uint8((float64(c.R)*sa + float64(img.Pix[i+0])*da*(1-sa)) / oa)
	img.Pix[i+1] = uint8((float64(c.G)*sa + float64(img.Pix[i+1])*da*(1-sa)) / oa)
	img.Pix[i+2] = uint8((float64(c.B)*sa + float64(img.Pix[i+2])*da*(1-sa)) / oa)
	img.Pix[i+3] = uint8(oa * 255)
}

// enterBackground hides the Dock icon while the window lives in the tray.
// Other platforms ignore the activation policy.
func (s *session) enterBackground() {
	mygo.App.SetActivationPolicy(mygo.ActivationPolicyAccessory)
}

// enterForeground restores the Dock icon when the window comes back.
func (s *session) enterForeground() {
	mygo.App.SetActivationPolicy(mygo.ActivationPolicyRegular)
}

// showWindow brings the main window back from the tray.
func (s *session) showWindow() {
	s.enterForeground()
	mygo.App.Show()
	w := s.win
	if w == nil {
		return
	}
	if w.IsMinimized() {
		w.Restore()
	}
	w.Show()
	w.Focus()
}

// quitApp is the explicit exit: it ends the process even when the window
// would otherwise keep it running in the tray.
func (s *session) quitApp() {
	s.forceQuit.Store(true)
	mygo.App.Quit()
}

// toggleProxy starts or stops the proxy from the tray menu.
func (s *session) toggleProxy(running bool) {
	var err error
	if running {
		err = s.app.Stop()
	} else {
		err = s.app.Start()
	}
	if err != nil {
		log.Printf("状态栏切换代理失败: %v", err)
	}
}

// setupTray adds the menu bar icon and its menu.
func (s *session) setupTray() {
	t, err := mygo.NewTray(mygo.TrayOptions{
		ID:      "httplog",
		Icon:    trayIconDisabled,
		ToolTip: "Httplog · 代理未启动",
	})
	if err != nil {
		log.Printf("创建状态栏图标失败: %v", err)
		return
	}
	s.tray = t
	s.syncTray(s.app.Status())
}

// syncTray swaps the icon and menu to match the proxy state.
func (s *session) syncTray(st model.Status) {
	if s.tray == nil {
		return
	}
	icon := trayIconDisabled
	tip := "Httplog · 代理未启动"
	if st.Running {
		icon = trayIconActive
		tip = "Httplog · 代理运行中"
	}
	_ = s.tray.SetIcon(icon, false)
	s.tray.SetToolTip(tip)
	s.tray.SetMenu(s.trayMenu(st.Running))
}

func (s *session) trayMenu(running bool) *mygo.Menu {
	toggleLabel := "开始代理"
	if running {
		toggleLabel = "停止代理"
	}
	return mygo.NewMenu([]*mygo.MenuItem{
		{Label: "显示界面", Click: func(*mygo.MenuItem, *mygo.Window) {
			s.showWindow()
		}},
		{Label: toggleLabel, Click: func(*mygo.MenuItem, *mygo.Window) {
			go s.toggleProxy(running)
		}},
		mygo.Separator(),
		{Label: "退出程序", Click: func(*mygo.MenuItem, *mygo.Window) {
			s.quitApp()
		}},
	})
}
