package site

import (
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/CypherNova1337/touchstone/internal/report"
)

// cell is one tool on one track in the board.
type cell struct {
	Has       bool
	Track     string
	Name      string
	F1        float64
	Precision float64
	Recall    float64
	Runs      int
	Bin       int // 0-5, the step of the sequential ramp
}

type boardRow struct {
	Tool  string
	Mean  float64
	Cells []cell
}

// board is every tool against every track it ran on, ordered by mean F1.
func board(sections []section) []boardRow {
	byTool := map[string]*boardRow{}
	for i, s := range sections {
		for _, t := range s.Card.Tools {
			r := byTool[t.Tool]
			if r == nil {
				r = &boardRow{Tool: t.Tool, Cells: make([]cell, len(sections))}
				byTool[t.Tool] = r
			}
			f1 := t.F1
			if math.IsNaN(f1) {
				f1 = 0
			}
			r.Cells[i] = cell{Has: true, Track: s.ID, Name: s.Name, F1: f1, Precision: t.Precision, Recall: t.Recall, Runs: t.Runs, Bin: bin(f1)}
		}
	}
	var rows []boardRow
	for _, r := range byTool {
		n, sum := 0, 0.0
		for _, c := range r.Cells {
			if c.Has {
				n++
				sum += c.F1
			}
		}
		r.Mean = sum / float64(n)
		rows = append(rows, *r)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Mean != rows[j].Mean {
			return rows[i].Mean > rows[j].Mean
		}
		return rows[i].Tool < rows[j].Tool
	})
	return rows
}

func bin(f1 float64) int {
	switch {
	case f1 >= 0.95:
		return 5
	case f1 >= 0.85:
		return 4
	case f1 >= 0.7:
		return 3
	case f1 >= 0.5:
		return 2
	case f1 >= 0.3:
		return 1
	}
	return 0
}

// point is one tool, or several that landed on the same spot, in a
// precision/recall chart.
type point struct {
	X, Y   float64 // pixels
	LX, LY float64 // label position
	Anchor string
	Label  string
	Tip    string
}

const (
	chartW, chartH   = 300.0, 260.0
	padL, padR       = 40.0, 16.0
	padT, padB       = 14.0, 36.0
	plotW, plotH     = chartW - padL - padR, chartH - padT - padB
	labelGap, labelH = 8.0, 13.0
)

// scatter places every tool of a track by recall (x) and precision (y),
// merges tools that sit on the same spot, and spreads labels so they don't
// overlap.
func scatter(c report.Card) []point {
	type spot struct {
		p, r  float64
		names []string
		tips  []string
	}
	var spots []*spot
	for _, t := range c.Tools {
		p, r := t.Precision, t.Recall
		if math.IsNaN(p) {
			p = 0
		}
		if math.IsNaN(r) {
			r = 0
		}
		tip := fmt.Sprintf("%s: precision %s, recall %s", t.Tool, pct(t.Precision), pct(t.Recall))
		var hit *spot
		for _, s := range spots {
			if math.Abs(s.p-p) < 0.015 && math.Abs(s.r-r) < 0.015 {
				hit = s
			}
		}
		if hit == nil {
			hit = &spot{p: p, r: r}
			spots = append(spots, hit)
		}
		hit.names = append(hit.names, t.Tool)
		hit.tips = append(hit.tips, tip)
	}
	var pts []point
	for _, s := range spots {
		x := padL + s.r*plotW
		y := padT + (1-s.p)*plotH
		label := strings.Join(s.names, ", ")
		if len(s.names) > 2 {
			label = fmt.Sprintf("%s +%d", s.names[0], len(s.names)-1)
		}
		pt := point{X: x, Y: y, LY: y + 4, Label: label, Tip: strings.Join(s.tips, "\n")}
		if s.r > 0.55 {
			pt.LX, pt.Anchor = x-labelGap, "end"
		} else {
			pt.LX, pt.Anchor = x+labelGap, "start"
		}
		pts = append(pts, pt)
	}
	// Label a point only where its label fits beside it: best tools first,
	// the rest keep their tooltip.
	sort.SliceStable(pts, func(a, b int) bool { return pts[a].Y+(chartW-pts[a].X) < pts[b].Y+(chartW-pts[b].X) })
	type box struct{ x0, x1, y0, y1 float64 }
	var placed []box
	for _, p := range pts {
		placed = append(placed, box{p.X - 6, p.X + 6, p.Y - 6, p.Y + 6})
	}
	for i := range pts {
		p := &pts[i]
		w := 6.2 * float64(len(p.Label))
		b := box{p.LX, p.LX + w, p.LY - 10, p.LY + 3}
		if p.Anchor == "end" {
			b.x0, b.x1 = p.LX-w, p.LX
		}
		ok := b.x0 >= 0 && b.x1 <= chartW
		for k, o := range placed {
			if k == i {
				continue
			}
			if b.x0 < o.x1 && o.x0 < b.x1 && b.y0 < o.y1 && o.y0 < b.y1 {
				ok = false
				break
			}
		}
		if ok {
			placed = append(placed, b)
		} else {
			p.Label = ""
		}
	}
	return pts
}

func pct(v float64) string {
	if math.IsNaN(v) {
		return "–"
	}
	return fmt.Sprintf("%.0f%%", v*100)
}

// Badge colors: the status palette, with the score always written on it.
var badgeColors = []struct {
	min      float64
	bg, text string
}{
	{0.9, "#0aac23", "#ffffff"},
	{0.7, "#fbb315", "#191919"},
	{0, "#dc3c3d", "#ffffff"},
}

// badge draws a shields-style SVG: "touchstone <label>" and the F1.
func badge(label string, f1 float64) string {
	left := "touchstone " + label
	right := "F1 " + fmt.Sprintf("%.2f", f1)
	if math.IsNaN(f1) {
		right = "F1 –"
	}
	bg, ink := badgeColors[2].bg, badgeColors[2].text
	for _, c := range badgeColors {
		if !math.IsNaN(f1) && f1 >= c.min {
			bg, ink = c.bg, c.text
			break
		}
	}
	lw := 10 + 6.6*float64(len(left))
	rw := 10 + 6.8*float64(len(right))
	esc := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")
	return fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" width="%.0f" height="20" role="img" aria-label="%s: %s">`+
		`<title>%s: %s</title><clipPath id="r"><rect width="%.0f" height="20" rx="3"/></clipPath><g clip-path="url(#r)">`+
		`<rect width="%.0f" height="20" fill="#24292f"/><rect x="%.0f" width="%.0f" height="20" fill="%s"/></g>`+
		`<g font-family="Verdana,DejaVu Sans,sans-serif" font-size="11"><text x="%.0f" y="14" fill="#d4a017">%s</text>`+
		`<text x="%.0f" y="14" fill="%s">%s</text></g></svg>`,
		lw+rw, esc.Replace(left), right, esc.Replace(left), right, lw+rw,
		lw, lw, rw, bg, 5.0, esc.Replace(left), lw+5, ink, right)
}
