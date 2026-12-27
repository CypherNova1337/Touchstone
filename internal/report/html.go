package report

import (
	"bytes"
	"html/template"
	"math"
)

// Style is the stylesheet every Touchstone page shares.
const Style = `:root{color-scheme:light dark;--bg:light-dark(#f6f4ef,#0e1114);--ink:light-dark(#191919,#e8ecef);--mut:light-dark(#5b6670,#98a3ad);--rule:light-dark(#e3e0d8,#262e36);--good:light-dark(#1f9d55,#0aac23);--mid:light-dark(#c88a04,#d28e05);--bad:light-dark(#dc3c3d,#eb6263);--bar:light-dark(#ece9e1,#1d242b);--gold:#d4a017}
body{border-top:4px solid var(--gold)}h1{letter-spacing:-.02em}h1:first-letter{color:var(--gold)}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}
main{max-width:1100px;margin:0 auto;padding:32px 16px 64px}
h1{font-size:30px;margin:0 0 4px}h2{font-size:19px;margin:36px 0 4px}
.sub{color:var(--mut);margin:0 0 24px}
.scroll{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--rule);vertical-align:middle;white-space:nowrap}
th{font-size:13px;color:var(--mut);font-weight:600}
td.wrap{white-space:normal}
.meter{display:flex;align-items:center;gap:8px;min-width:150px}
.meter span{flex:1;height:8px;background:var(--bar);border-radius:4px;overflow:hidden}
.meter i{display:block;height:100%}
.good i{background:var(--good)}.mid i{background:var(--mid)}.bad i{background:var(--bad)}.na i{background:transparent}
.note{color:var(--bad);font-weight:600}
.tag{color:var(--mut);font-size:13px}
`

// Funcs are the helpers page templates use for percentages and meters.
var Funcs = template.FuncMap{
	"pct": pct,
	"w": func(v float64) float64 {
		if math.IsNaN(v) {
			return 0
		}
		return math.Round(v*1000) / 10
	},
	"cls": func(v float64) string {
		switch {
		case math.IsNaN(v):
			return "na"
		case v >= 0.95:
			return "good"
		case v >= 0.7:
			return "mid"
		default:
			return "bad"
		}
	},
	"wrong":  func(r Row) string { return r.wrongText() },
	"recall": func(r Row) string { return r.recallText() },
	"notes":  func(r Row) []string { return r.notes() },
}

var page = template.Must(template.New("card").Funcs(Funcs).Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Touchstone scorecard</title>
<style>
` + Style + `</style>
</head>
<body><main>
<h1>Touchstone scorecard</h1>
<p class="sub">Generated {{.Generated.Format "2006-01-02 15:04 UTC"}}{{if gt .Runs 1}} · up to {{.Runs}} runs per pair{{end}}{{with .Holdout}} · holdout key {{.}}{{end}}</p>
<div class="scroll"><table>
<tr><th>Tool</th><th>Version</th><th>Precision</th><th>Recall</th><th>F1</th><th>Wrong</th><th>Silent</th><th>Off-target</th><th>Time</th></tr>
{{range .Tools}}<tr>
<td><b>{{.Tool}}</b></td><td>{{.Version}}{{if not .Reviewed}} <span class="tag">unreviewed</span>{{end}}</td>
<td><div class="meter {{cls .Precision}}"><span><i style="width:{{w .Precision}}%"></i></span>{{pct .Precision}}</div></td>
<td><div class="meter {{cls .Recall}}"><span><i style="width:{{w .Recall}}%"></i></span>{{pct .Recall}}</div></td>
<td>{{printf "%.2f" .F1}}</td><td>{{.FP}}</td><td>{{.Silent}} / {{.Runs}}</td><td>{{.OffTarget}}</td><td>{{printf "%.1f" .Seconds}}s</td>
</tr>{{end}}
</table></div>
{{range .Scenarios}}
<h2>{{.ID}}</h2><p class="sub">{{.Title}}</p>
<div class="scroll"><table>
<tr><th>Tool</th><th>Found</th><th>Precision</th><th>Recall</th><th>Wrong</th><th>Notes</th></tr>
{{range .Rows}}<tr>
<td><b>{{.Tool}}</b></td><td>{{.TP}} of {{.Expected}}</td>
<td><div class="meter {{cls .Precision}}"><span><i style="width:{{w .Precision}}%"></i></span>{{pct .Precision}}</div></td>
<td><div class="meter {{cls .Recall}}"><span><i style="width:{{w .Recall}}%"></i></span>{{recall .}}</div></td>
<td class="wrap">{{wrong .}}</td>
<td class="wrap">{{range notes .}}<div class="note">{{.}}</div>{{end}}</td>
</tr>{{end}}
</table></div>
{{end}}
</main></body></html>
`))

func HTML(c Card) string {
	var b bytes.Buffer
	if err := page.Execute(&b, c); err != nil {
		return "<pre>" + template.HTMLEscapeString(err.Error()) + "</pre>"
	}
	return b.String()
}
