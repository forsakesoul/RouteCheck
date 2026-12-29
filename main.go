package main

import (
	_ "embed"
	"encoding/base64"
	"github.com/egoist/mygo"
	"log"
	"os"
	"path/filepath"
	"strings"
)

//go:embed ui/app.html
var pageHTML string

//go:embed ui/style.css
var pageStyle string

//go:embed ui/app.js
var pageScript string

//go:embed assets/title.png
var icon []byte

func renderPage(iconBase64 string) string {
	return strings.NewReplacer(
		"/*STYLE*/", pageStyle,
		"/*SCRIPT*/", pageScript,
		"ICON_DATA", iconBase64,
	).Replace(pageHTML)
}

func main() {
	mygo.App.SetName("RouteCheck")
	if !mygo.App.RequestSingleInstanceLock() {
		return
	}
	home, err := os.UserConfigDir()
	if err != nil {
		log.Fatal(err)
	}
	svc := &Service{dir: filepath.Join(home, "RouteCheck")}
	updates := &Updates{dir: svc.dir, current: mygo.App.Version(), check: checkRelease}
	mygo.Bind(svc, updates)
	var w *mygo.Window
	open := func() {
		if w != nil {
			w.Show()
			w.Focus()
		}
	}
	mygo.App.OnSecondInstance(func([]string, string) { open() })
	mygo.App.OnActivate(func(visible bool) {
		if !visible {
			open()
		}
	})
	mygo.App.WhenReady(func() {
		w = mygo.NewWindow(mygo.WindowOptions{Title: "RouteCheck", TitleBarStyle: mygo.TitleBarHiddenInset, TrafficLightPosition: &mygo.Point{X: 16, Y: 11}, BackgroundColor: "#0b131f",
			Width: 1220, Height: 920, MinWidth: 850, MinHeight: 620})
		w.Page().OnWillNavigate(func(e *mygo.NavigateEvent) { e.PreventDefault() })
		w.Page().LoadHTML(renderPage(base64.StdEncoding.EncodeToString(icon)), "")
		stopping := false
		mygo.App.OnBeforeQuit(func(e *mygo.QuitEvent) {
			// Keep the process alive while the updater swaps the two app bundles.
			if updates.installing.Load() {
				e.PreventDefault()
				open()
				return
			}
			stopping = true
			svc.shutdown()
		})
		tray, e := mygo.NewTray(mygo.TrayOptions{Title: "⇄ RC", ToolTip: "RouteCheck"})
		if e != nil {
			log.Print(e)
			return
		}
		tray.OnClick(open)
		w.OnClose(func(e *mygo.CloseEvent) {
			if !stopping {
				e.PreventDefault()
				w.Hide()
			}
		})
		mygo.App.OnWillQuit(func(*mygo.QuitEvent) { tray.Destroy() })
	})
	if err := mygo.App.Run(); err != nil {
		log.Fatal(err)
	}
}
