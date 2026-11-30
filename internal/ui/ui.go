// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

// Package ui renders ARAH's live, sqlmap-inspired terminal progress:
// phase headers, a streaming spinner + progress bar, tagged log lines and a
// final summary. Everything degrades to plain text when the destination is
// not a TTY (or colour is disabled), so pipes stay clean.
package ui

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/nullchalant/arah/internal/httpx"
	"github.com/nullchalant/arah/internal/model"
)

// ---- palette (xterm-256) ----

const (
	colorCyan   = 51
	colorPurple = 141
	colorPink   = 213
	colorBlue   = 45
	colorGreen  = 82
	colorAmber  = 214
	colorRed    = 196
	colorGrey   = 245
	colorFaint  = 240
	colorWhite  = 255
)

var phasePalette = []int{colorCyan, colorPurple, colorPink, colorBlue, colorGreen}

var spinner = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

// Config controls the renderer.
type Config struct {
	Enabled  bool      // false = silent (still writes nothing)
	Color    bool      // ANSI colours
	Animated bool      // spinner goroutine + live status line (needs a TTY)
	Out      io.Writer // defaults to os.Stdout
}

// Banner is the startup header payload.
type Banner struct {
	Version    string
	Expanded   string
	Author     string
	Repo       string
	Target     string
	Rate       int
	Authorized bool
	Proxy      string
	UA         string
}

// UI is a thread-safe progress renderer. All methods are no-ops when disabled.
type UI struct {
	mu       sync.Mutex
	out      io.Writer
	enabled  bool
	color    bool
	animated bool
	width    int
	start    time.Time
	stopCh   chan struct{}
	wg       sync.WaitGroup

	// phase state
	phases     int
	phaseIdx   int
	phaseName  string
	phaseStart time.Time
	phaseHits  int
	hits       int

	// progress-bar state
	hasBar   bool
	cur      int
	total    int
	barLabel string
	barStart time.Time
	plainPct int
	spinIdx  int
	lineOn   bool

	// request-rate sampling
	lastReqs int64
	lastTick time.Time
	rps      float64
}

// seg is one styled chunk of a rendered line.
type seg struct {
	text  string
	color int
	style string // "" plain, "1" bold, "2" dim
}

// kvRow is a boxed key/value row.
type kvRow struct {
	k, v  string
	color int
}

// New builds a UI and starts the animation loop when Animated is set.
func New(cfg Config) *UI {
	out := cfg.Out
	if out == nil {
		out = os.Stdout
	}
	u := &UI{
		out:      out,
		enabled:  cfg.Enabled,
		color:    cfg.Color,
		animated: cfg.Animated,
		width:    termWidth(out),
		start:    time.Now(),
		plainPct: -1,
	}
	if u.width <= 0 {
		u.width = 100
	}
	if u.width > 220 {
		u.width = 220
	}
	if u.enabled && u.animated {
		u.stopCh = make(chan struct{})
		u.wg.Add(1)
		go u.loop()
	}
	return u
}

// IsTTY reports whether w is a character device (terminal).
func IsTTY(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// Enabled reports whether the UI will render anything.
func (u *UI) Enabled() bool { return u.enabled }

// SetPhases declares how many phases this run will have.
func (u *UI) SetPhases(n int) {
	u.mu.Lock()
	u.phases = n
	u.mu.Unlock()
}

// ---- animation loop ----

func (u *UI) loop() {
	defer u.wg.Done()
	tk := time.NewTicker(90 * time.Millisecond)
	defer tk.Stop()
	stop := u.stopCh
	for {
		select {
		case <-stop:
			return
		case now := <-tk.C:
			u.mu.Lock()
			u.spinIdx++
			reqs := httpx.Requests()
			if !u.lastTick.IsZero() {
				if dt := now.Sub(u.lastTick).Seconds(); dt > 0 {
					inst := float64(reqs-u.lastReqs) / dt
					if inst < 0 {
						inst = 0
					}
					u.rps = 0.75*u.rps + 0.25*inst
				}
			}
			u.lastReqs, u.lastTick = reqs, now
			u.drawLocked()
			u.mu.Unlock()
		}
	}
}

// Finish stops the animation and clears the live line. Idempotent.
func (u *UI) Finish() {
	if u == nil {
		return
	}
	u.mu.Lock()
	stop := u.stopCh
	u.stopCh = nil
	u.mu.Unlock()
	if stop != nil {
		close(stop)
		u.wg.Wait()
	}
	u.mu.Lock()
	u.clearLineLocked()
	u.lineOn = false
	u.mu.Unlock()
}

// ---- banner ----

// Banner prints the startup logo + target box.
func (u *UI) Banner(b Banner) {
	if !u.enabled {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()

	logoTop := "▄▀█ █▀█ ▄▀█ █ █"
	logoBot := "█▀█ █▀▄ █▀█ █▀█"
	fmt.Fprintf(u.out, "\n  %s   %s\n", u.fg(logoTop, colorCyan), u.dim("v"+b.Version))
	fmt.Fprintf(u.out, "  %s   %s\n", u.fg(logoBot, colorPurple), u.fg(b.Expanded, colorWhite))
	byline := "by " + b.Author
	if b.Repo != "" {
		byline += " · " + b.Repo
	}
	fmt.Fprintf(u.out, "  %s   %s\n\n", strings.Repeat(" ", 11), u.dim(byline))

	mode, modeCol := "PASSIVE · recon + fingerprint only", colorAmber
	if b.Authorized {
		mode, modeCol = "ACTIVE · GET-only · rate-limited · scope-locked", colorGreen
	}
	rows := []kvRow{
		{"target", b.Target, colorWhite},
		{"mode", mode, modeCol},
		{"rate", fmt.Sprintf("%d req/s", b.Rate), colorWhite},
	}
	if b.Proxy != "" {
		rows = append(rows, kvRow{"proxy", b.Proxy, colorWhite})
	}
	w := u.width - 4
	if w > 64 {
		w = 64
	}
	if w < 44 {
		w = 44
	}
	u.boxLocked(rows, w)
	fmt.Fprintf(u.out, "  %s %s\n", u.dim("ua "), u.dim(clip(b.UA, u.width-8)))
	fmt.Fprintf(u.out, "  %s %s\n\n", u.fg("[!]", colorAmber),
		u.dim("authorized targets only — scope is your responsibility"))
	u.lineOn = false
}

// ---- phases ----

// Phase closes the previous phase and starts a new one.
func (u *UI) Phase(name, desc string) {
	if !u.enabled {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()

	now := time.Now()
	if u.phaseIdx > 0 {
		u.clearLineLocked()
		el := now.Sub(u.phaseStart)
		if el < time.Second {
			el = el.Round(time.Millisecond)
		} else {
			el = el.Round(100 * time.Millisecond)
		}
		extra := ""
		if u.phaseHits > 0 {
			extra = fmt.Sprintf(" · %d hit(s)", u.phaseHits)
		}
		fmt.Fprintf(u.out, "  %s %s %s\n", u.fg("✓", colorGreen),
			u.fg(u.phaseName, colorGreen), u.dim("· "+el.String()+extra))
	}

	u.phaseIdx++
	u.phaseStart = now
	u.phaseName = strings.ToUpper(name)
	u.phaseHits = 0
	u.hasBar = false
	u.cur, u.total, u.barLabel = 0, 0, ""
	u.barStart = time.Time{}
	u.plainPct = -1

	col := u.phaseColorLocked()
	head := "▸ "
	if u.phases > 0 {
		head += strconv.Itoa(u.phaseIdx) + "/" + strconv.Itoa(u.phases) + " · "
	}
	head += u.phaseName
	if desc != "" {
		head += "  ·  " + desc
	}
	pad := u.width - 5 - utf8.RuneCountInString(head)
	if pad < 3 {
		pad = 3
	}
	u.clearLineLocked()
	fmt.Fprintf(u.out, "  %s %s\n", u.bold(u.fg(head, col)), u.dim(strings.Repeat("─", pad)))
	u.lineOn = false
	u.drawLocked()
}

func (u *UI) phaseColorLocked() int {
	if u.phaseIdx <= 0 {
		return colorCyan
	}
	return phasePalette[(u.phaseIdx-1)%len(phasePalette)]
}

// ---- log lines ----

// Info prints an informational line.
func (u *UI) Info(format string, a ...any) { u.log("INFO", colorBlue, format, a...) }

// OK prints a success line.
func (u *UI) OK(format string, a ...any) { u.log("+", colorGreen, format, a...) }

// Warn prints a warning line.
func (u *UI) Warn(format string, a ...any) { u.log("!", colorAmber, format, a...) }

// Err prints an error line.
func (u *UI) Err(format string, a ...any) { u.log("✗", colorRed, format, a...) }

func (u *UI) log(tag string, tagColor int, format string, a ...any) {
	if !u.enabled {
		return
	}
	msg := fmt.Sprintf(format, a...)
	u.mu.Lock()
	defer u.mu.Unlock()
	u.clearLineLocked()
	fmt.Fprintf(u.out, "%s %s %s\n", u.dim("["+time.Now().Format("15:04:05")+"]"),
		u.fg("["+tag+"]", tagColor), msg)
	u.drawLocked()
}

// Hit streams a finding as soon as it is discovered.
func (u *UI) Hit(sev model.Severity, title, url string) {
	if !u.enabled {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.hits++
	u.phaseHits++
	label := strings.ToUpper(string(sev))
	u.clearLineLocked()
	fmt.Fprintf(u.out, "%s %s %s  %s\n",
		u.dim("["+time.Now().Format("15:04:05")+"]"),
		u.fg("[+]", colorGreen),
		u.bold(u.fg(fmt.Sprintf("%-8s", label), sevColor(sev))),
		title)
	fmt.Fprintf(u.out, "%s%s\n", strings.Repeat(" ", 24), u.dim("↳ "+url))
	u.drawLocked()
}

// ---- progress bar ----

// Bar updates the live progress bar. total <= 0 renders an indeterminate
// "marquee" bar (used while nuclei runs without a known request count).
func (u *UI) Bar(cur, total int, label string) {
	if !u.enabled {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.hasBar {
		u.hasBar = true
		u.barStart = time.Now()
	}
	u.cur, u.total, u.barLabel = cur, total, label

	if u.animated {
		u.drawLocked()
		return
	}
	if total <= 0 {
		return
	}
	pct := cur * 100 / total
	if cur == 0 || cur == total || pct/10 > u.plainPct/10 {
		u.plainPct = pct
		fmt.Fprintf(u.out, "  %s %3d%%  %d/%d  %s\n", plainBar(pct), pct, cur, total, clip(label, u.width-30))
	}
}

// ---- rendering ----

func (u *UI) clearLineLocked() {
	if u.animated && u.lineOn {
		fmt.Fprint(u.out, "\r\x1b[K")
	}
}

func (u *UI) drawLocked() {
	if !u.enabled || !u.animated || !u.lineOn && u.phaseIdx == 0 {
		return
	}
	line := u.render(u.statusSegs(), u.width-1)
	fmt.Fprint(u.out, "\r"+line+"\x1b[K")
	u.lineOn = true
}

func (u *UI) statusSegs() []seg {
	col := u.phaseColorLocked()
	frame := spinner[u.spinIdx%len(spinner)]
	name := u.phaseName
	if name == "" {
		name = "starting"
	}
	segs := []seg{
		{frame + " ", col, "1"},
	}
	if u.phases > 0 && u.phaseIdx > 0 {
		segs = append(segs, seg{fmt.Sprintf("%d/%d ", u.phaseIdx, u.phases), colorFaint, ""})
	}
	segs = append(segs, seg{name, col, "1"}, seg{"  ", 0, ""})
	segs = append(segs, u.barSegs()...)
	segs = append(segs, seg{"  ", 0, ""})

	if u.total > 0 {
		pct := u.cur * 100 / u.total
		segs = append(segs,
			seg{fmt.Sprintf("%3d%%", pct), col, "1"},
			seg{fmt.Sprintf("  %d/%d", u.cur, u.total), colorGrey, ""},
		)
	} else {
		segs = append(segs, seg{"working", colorGrey, ""})
	}
	if u.hits > 0 {
		segs = append(segs, seg{fmt.Sprintf("  ✦ %d", u.hits), colorGreen, "1"})
	}
	if reqs := httpx.Requests(); reqs > 0 {
		segs = append(segs, seg{fmt.Sprintf("  req %d", reqs), colorFaint, ""})
	}
	if u.rps > 0.05 {
		segs = append(segs, seg{fmt.Sprintf("  ⚡%.1f/s", u.rps), colorFaint, ""})
	}
	segs = append(segs, seg{"  ⏱ " + fmtDur(time.Since(u.start)), colorFaint, ""})
	if eta, ok := u.etaLocked(); ok && eta > 0 {
		segs = append(segs, seg{"  eta " + fmtDur(eta), colorFaint, ""})
	}
	if u.total > 0 && u.barLabel != "" {
		segs = append(segs, seg{"  ·  " + u.barLabel, colorGrey, ""})
	}
	return segs
}

func (u *UI) etaLocked() (time.Duration, bool) {
	if !u.hasBar || u.total <= 0 || u.cur <= 0 || u.barStart.IsZero() {
		return 0, false
	}
	el := time.Since(u.barStart)
	eta := time.Duration(float64(el) / float64(u.cur) * float64(u.total-u.cur))
	return eta, true
}

func (u *UI) barSegs() []seg {
	w := 10
	switch {
	case u.width >= 130:
		w = 28
	case u.width >= 110:
		w = 22
	case u.width >= 90:
		w = 16
	}
	if u.total <= 0 {
		// indeterminate: a comet sweeping the track
		pos := u.spinIdx % (w + 6)
		out := make([]seg, 0, w)
		for i := 0; i < w; i++ {
			d := i - pos
			if d < 0 {
				d = -d
			}
			if d <= 2 {
				out = append(out, seg{"█", colorCyan, ""})
			} else {
				out = append(out, seg{"░", colorFaint, ""})
			}
		}
		return out
	}
	filled := u.cur * w / u.total
	if filled > w {
		filled = w
	}
	out := make([]seg, 0, w)
	for i := 0; i < w; i++ {
		if i < filled {
			t := 0.0
			if w > 1 {
				t = float64(i) / float64(w-1)
			}
			out = append(out, seg{"█", gradColor(t), ""})
		} else {
			out = append(out, seg{"░", colorFaint, ""})
		}
	}
	return out
}

// render concatenates styled segments, truncating (ANSI-aware) at max runes.
func (u *UI) render(segs []seg, max int) string {
	if max <= 0 {
		max = 1 << 30
	}
	var b strings.Builder
	n := 0
	for _, s := range segs {
		if n >= max {
			break
		}
		t := s.text
		if keep := max - n; utf8.RuneCountInString(t) > keep {
			t = clip(t, keep)
		}
		if u.color && (s.color != 0 || s.style != "") {
			if s.style != "" {
				b.WriteString("\x1b[" + s.style + "m")
			}
			if s.color != 0 {
				b.WriteString("\x1b[38;5;" + strconv.Itoa(s.color) + "m")
			}
			b.WriteString(t)
			b.WriteString("\x1b[0m")
		} else {
			b.WriteString(t)
		}
		n += utf8.RuneCountInString(t)
	}
	return b.String()
}

// ---- summary ----

// Summary prints the final report overview.
func (u *UI) Summary(rep model.Report, mdPath, jsonPath string) {
	if !u.enabled {
		return
	}
	u.Finish()
	u.mu.Lock()
	defer u.mu.Unlock()

	counts := map[model.Severity]int{}
	for _, f := range rep.Findings {
		counts[f.Severity]++
	}
	el := rep.FinishedAt.Sub(rep.StartedAt)
	if el <= 0 {
		el = time.Since(rep.StartedAt)
	}

	fmt.Fprintf(u.out, "\n  %s\n", u.bold(u.fg("▍ SUMMARY", colorPurple)))

	rows := []kvRow{
		{"target", rep.Target, colorWhite},
	}
	status := strconv.Itoa(rep.Status)
	if rep.Title != "" {
		status += " · " + rep.Title
	}
	rows = append(rows, kvRow{"status", status, colorWhite})
	if rep.Server != "" {
		rows = append(rows, kvRow{"server", rep.Server, colorWhite})
	}
	if len(rep.Tech) > 0 {
		var names []string
		for _, t := range rep.Tech {
			names = append(names, t.Name)
		}
		rows = append(rows, kvRow{"tech", strings.Join(names, ", "), colorWhite})
	}
	if len(rep.WAF) > 0 {
		rows = append(rows, kvRow{"waf", strings.Join(rep.WAF, ", "), colorAmber})
	}
	fsum := fmt.Sprintf("%d", len(rep.Findings))
	if len(rep.Findings) > 0 {
		fsum += fmt.Sprintf("  ·  critical %d · high %d · medium %d · low %d · info %d",
			counts[model.SevCritical], counts[model.SevHigh], counts[model.SevMedium],
			counts[model.SevLow], counts[model.SevInfo])
	}
	fcol := colorGrey
	if counts[model.SevHigh]+counts[model.SevCritical] > 0 {
		fcol = colorRed
	} else if counts[model.SevMedium] > 0 {
		fcol = colorAmber
	} else if len(rep.Findings) > 0 {
		fcol = colorGreen
	}
	rows = append(rows, kvRow{"findings", fsum, fcol})
	rows = append(rows, kvRow{"requests", strconv.FormatInt(httpx.Requests(), 10) + "  ·  elapsed " + fmtDur(el), colorGrey})
	w := u.width - 4
	if w > 74 {
		w = 74
	}
	if w < 48 {
		w = 48
	}
	u.boxLocked(rows, w)

	if len(rep.Findings) > 0 {
		fmt.Fprintln(u.out)
		limit := len(rep.Findings)
		if limit > 25 {
			limit = 25
		}
		for _, f := range rep.Findings[:limit] {
			fmt.Fprintf(u.out, "  %s %s\n", u.fg(fmt.Sprintf("[%-8s]", strings.ToUpper(string(f.Severity))), sevColor(f.Severity)), u.bold(f.Title))
			fmt.Fprintf(u.out, "  %s%s\n", strings.Repeat(" ", 11), u.dim(clip(f.URL, u.width-14)))
		}
		if len(rep.Findings) > limit {
			fmt.Fprintf(u.out, "  %s\n", u.dim(fmt.Sprintf("… %d more in the report", len(rep.Findings)-limit)))
		}
	}
	fmt.Fprintln(u.out)
	fmt.Fprintf(u.out, "  %s %s\n", u.dim("report"), u.fg(mdPath, colorCyan))
	fmt.Fprintf(u.out, "  %s %s\n", u.dim("json  "), u.fg(jsonPath, colorCyan))
	fmt.Fprintf(u.out, "\n  %s %s\n\n", u.fg("▍", colorGreen),
		u.dim(fmt.Sprintf("done in %s · %d requests", fmtDur(el), httpx.Requests())))
}

// ---- primitives ----

func (u *UI) boxLocked(rows []kvRow, width int) {
	inner := width - 4
	if inner < 20 {
		inner = 20
	}
	keyW := 0
	for _, r := range rows {
		if l := utf8.RuneCountInString(r.k); l > keyW {
			keyW = l
		}
	}
	fmt.Fprintf(u.out, "  %s\n", u.dim("┌"+strings.Repeat("─", inner)+"┐"))
	for _, r := range rows {
		vmax := inner - 4 - keyW
		if vmax < 8 {
			vmax = 8
		}
		v := clip(r.v, vmax)
		pad := inner - 4 - keyW - utf8.RuneCountInString(v)
		if pad < 0 {
			pad = 0
		}
		fmt.Fprintf(u.out, "  %s %s  %s%s %s\n", u.dim("│"),
			u.fg(fmt.Sprintf("%-*s", keyW, r.k), colorCyan),
			u.fg(v, r.color), strings.Repeat(" ", pad), u.dim("│"))
	}
	fmt.Fprintf(u.out, "  %s\n", u.dim("└"+strings.Repeat("─", inner)+"┘"))
}

func (u *UI) fg(s string, c int) string {
	if !u.color {
		return s
	}
	return "\x1b[38;5;" + strconv.Itoa(c) + "m" + s + "\x1b[0m"
}

func (u *UI) bold(s string) string {
	if !u.color {
		return s
	}
	return "\x1b[1m" + s + "\x1b[0m"
}

func (u *UI) dim(s string) string {
	if !u.color {
		return s
	}
	return "\x1b[2m" + s + "\x1b[0m"
}

func sevColor(s model.Severity) int {
	switch s {
	case model.SevCritical:
		return colorRed
	case model.SevHigh:
		return 203
	case model.SevMedium:
		return colorAmber
	case model.SevLow:
		return colorBlue
	}
	return colorGrey
}

// gradColor maps t in [0,1] across the cyan→purple gradient.
func gradColor(t float64) int {
	if t < 0 {
		t = 0
	}
	if t > 1 {
		t = 1
	}
	r := int(t * 180)
	g := int(255 - t*170)
	b := 255
	cube := func(v int) int {
		q := v / 51
		if q > 5 {
			q = 5
		}
		if q < 0 {
			q = 0
		}
		return q
	}
	return 16 + 36*cube(r) + 6*cube(g) + cube(b)
}

func plainBar(pct int) string {
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	w := 20
	fill := pct * w / 100
	if fill > w {
		fill = w
	}
	return "[" + strings.Repeat("#", fill) + strings.Repeat("-", w-fill) + "]"
}

func clip(s string, max int) string {
	if max <= 0 {
		return ""
	}
	rs := []rune(s)
	if len(rs) <= max {
		return s
	}
	if max == 1 {
		return "…"
	}
	return string(rs[:max-1]) + "…"
}

func fmtDur(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	d = d.Round(time.Second)
	h := int(d / time.Hour)
	m := int((d % time.Hour) / time.Minute)
	s := int((d % time.Minute) / time.Second)
	if h > 0 {
		return fmt.Sprintf("%d:%02d:%02d", h, m, s)
	}
	return fmt.Sprintf("%02d:%02d", m, s)
}

func envWidth() int {
	if n, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && n > 0 {
		return n
	}
	return 0
}
