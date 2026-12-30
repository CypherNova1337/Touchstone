package webd

import (
	"context"
	"database/sql"
	"fmt"
	"html"
	"net/http"
	"regexp"
	"strings"
	"time"

	_ "github.com/go-sql-driver/mysql"

	"github.com/CypherNova1337/touchstone/internal/scenario"
	"github.com/CypherNova1337/touchstone/internal/sqlworld"
)

// wafRule is the kind of keyword matching simple WAF rule sets do: it
// stops textbook payloads and lets comment-split ones through.
var wafRule = regexp.MustCompile(`(?i)union[\s+]+(all[\s+]+)?select|sleep\s*\(|benchmark\s*\(|information_schema|extractvalue\s*\(|updatexml\s*\(|\bor\s+1\s*=\s*1\b|'\s*or\s*'`)

// maxQueries bounds how many queries the app runs at once, so a scanner
// sending SLEEP payloads waits instead of piling up connections.
const maxQueries = 16

// SetDatabase tells an sqli host where its database listens.
func (s *Server) SetDatabase(addr string) { s.dbAddr = addr }

func (s *Server) database() (*sql.DB, error) {
	s.dbOnce.Do(func() {
		s.db, s.dbErr = sql.Open("mysql", sqlworld.DSN(s.dbAddr))
		if s.dbErr == nil {
			s.db.SetMaxOpenConns(maxQueries)
			s.db.SetConnMaxLifetime(time.Minute)
		}
	})
	return s.db, s.dbErr
}

// endpoint finds the app page a request is for.
func (s *Server) endpoint(r *http.Request) *scenario.Endpoint {
	for i := range s.cfg.Endpoints {
		if scenario.ContentKey(s.cfg.Endpoints[i].Path) == scenario.ContentKey(r.URL.Path) {
			return &s.cfg.Endpoints[i]
		}
	}
	return nil
}

func (s *Server) serveApp(w http.ResponseWriter, r *http.Request) {
	e := s.endpoint(r)
	if e == nil {
		writeHTML(w, http.StatusNotFound, s.page("Not found", "<p>That page doesn't exist.</p>"))
		return
	}
	switch s.cfg.Role {
	case "xss":
		s.serveXSS(w, r, e)
	case "ssti", "cmdi":
		s.proxyApp(w, r)
	case "lfi":
		s.serveLFI(w, r, e)
	case "redir":
		s.serveRedir(w, r, e)
	case "params":
		s.serveParams(w, r, e)
	default:
		s.serveSQLi(w, r, e)
	}
}

func (s *Server) serveSQLi(w http.ResponseWriter, r *http.Request, e *scenario.Endpoint) {
	v, _ := queryValue(r, e.Param)
	if v == "" {
		writeHTML(w, http.StatusOK, s.page("Search", fmt.Sprintf(`<form><input name="%s"><button>Go</button></form>`, html.EscapeString(e.Param))))
		return
	}
	if e.WAF && wafRule.MatchString(v) {
		writeHTML(w, http.StatusForbidden, s.page("Request blocked", "<p>Your request was blocked by our security policy. Reference: 0x7c1f</p>"))
		return
	}
	if e.RejectQuotes && strings.ContainsAny(v, `'"\`) {
		writeHTML(w, http.StatusBadRequest, s.page("Invalid input", "<p>Please use letters and numbers only.</p>"))
		return
	}
	db, err := s.database()
	if err != nil {
		writeHTML(w, http.StatusInternalServerError, s.page("Error", "<p>Something went wrong.</p>"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	var rows *sql.Rows
	if e.Safe {
		rows, err = db.QueryContext(ctx, bound(e.Query), v)
	} else {
		rows, err = db.QueryContext(ctx, strings.Replace(e.Query, "{}", v, 1))
	}
	var table [][]string
	var cols []string
	if err == nil {
		cols, table, err = collect(rows, 50)
	}
	if err != nil {
		switch e.Errors {
		case "verbose":
			writeHTML(w, http.StatusInternalServerError, s.page("Error", "<p class=\"error\"><b>Database error:</b> "+html.EscapeString(err.Error())+"</p>"))
			return
		case "generic":
			writeHTML(w, http.StatusInternalServerError, s.page("Error", "<p>Something went wrong. Please try again later.</p>"))
			return
		}
		table = nil
	}
	switch e.Show {
	case "exists":
		if len(table) > 0 {
			writeHTML(w, http.StatusOK, s.page("Result", "<p>In stock.</p>"))
		} else {
			writeHTML(w, http.StatusOK, s.page("Result", "<p>Sorry, we couldn't find that.</p>"))
		}
	case "none":
		writeHTML(w, http.StatusOK, s.page("Thanks", "<p>Thanks, we've noted your request.</p>"))
	default:
		var b strings.Builder
		b.WriteString("<table><tr>")
		for _, c := range cols {
			b.WriteString("<th>" + html.EscapeString(c) + "</th>")
		}
		b.WriteString("</tr>")
		for _, row := range table {
			b.WriteString("<tr>")
			for _, c := range row {
				b.WriteString("<td>" + html.EscapeString(c) + "</td>")
			}
			b.WriteString("</tr>")
		}
		b.WriteString("</table>")
		if len(table) == 0 {
			b.WriteString("<p>No results.</p>")
		}
		writeHTML(w, http.StatusOK, s.page("Results", b.String()))
	}
}

// bound turns the query into a prepared one: the quotes around {} go, and
// LIKE patterns are built around the bound value.
func bound(q string) string {
	for _, p := range [][2]string{
		{"'%{}%'", "CONCAT('%', ?, '%')"}, {"'{}%'", "CONCAT(?, '%')"}, {"'%{}'", "CONCAT('%', ?)"},
		{"'{}'", "?"}, {`"{}"`, "?"}, {"{}", "?"},
	} {
		if strings.Contains(q, p[0]) {
			return strings.Replace(q, p[0], p[1], 1)
		}
	}
	return q
}

func collect(rows *sql.Rows, limit int) ([]string, [][]string, error) {
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, nil, err
	}
	var out [][]string
	for rows.Next() && len(out) < limit {
		vals := make([]sql.NullString, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, nil, err
		}
		row := make([]string, len(cols))
		for i, v := range vals {
			row[i] = v.String
		}
		out = append(out, row)
	}
	return cols, out, rows.Err()
}

func (s *Server) page(title, body string) string {
	return fmt.Sprintf("<!DOCTYPE html><html><head><title>%s · %s</title></head><body><header><b>%s</b> · <a href=\"/\">Home</a></header><main><h1>%s</h1>%s</main></body></html>\n",
		html.EscapeString(title), html.EscapeString(s.site), html.EscapeString(s.site), html.EscapeString(title), body)
}
