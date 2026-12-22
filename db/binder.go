package db

import (
	"strconv"
	"strings"
)

// Dialect represents a supported SQL database dialect.
type Dialect string

const (
	DialectSQLite3  Dialect = "sqlite3"
	DialectPostgres Dialect = "postgres"
)

// Binder defines the interface for mapping and formatting SQL queries.
type Binder interface {
	Rebind(query string) string
}

// sqliteBinder is a pass-through implementation for standard '?' placeholders.
type sqliteBinder struct{}

func (b *sqliteBinder) Rebind(query string) string {
	return query
}

// postgresBinder maps '?' placeholders to Postgres '$1, $2, ...' placeholders.
type postgresBinder struct{}

func (b *postgresBinder) Rebind(query string) string {
	var sb strings.Builder
	sb.Grow(len(query) + 10)

	paramIndex := 1
	n := len(query)

	for i := 0; i < n; {
		ch := query[i]

		// 1. Line comment: -- ... \n
		if ch == '-' && i+1 < n && query[i+1] == '-' {
			start := i
			i += 2
			for i < n && query[i] != '\n' {
				i++
			}
			if i < n {
				i++ // include newline
			}
			sb.WriteString(query[start:i])
			continue
		}

		// 2. Block comment (supports PostgreSQL nested /* /* ... */ */)
		if ch == '/' && i+1 < n && query[i+1] == '*' {
			start := i
			depth := 1
			i += 2
			for i < n && depth > 0 {
				if query[i] == '/' && i+1 < n && query[i+1] == '*' {
					depth++
					i += 2
				} else if query[i] == '*' && i+1 < n && query[i+1] == '/' {
					depth--
					i += 2
				} else {
					i++
				}
			}
			sb.WriteString(query[start:i])
			continue
		}

		// 3. Single-quoted string ('...', handles '' always; \' / \\ only in E'...' / e'...' escape strings)
		if ch == '\'' {
			isEscapeString := i > 0 && (query[i-1] == 'E' || query[i-1] == 'e') && (i == 1 || !isTagPart(query[i-2]))
			start := i
			i++
			for i < n {
				if isEscapeString && query[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if query[i] == '\'' {
					i++
					if i < n && query[i] == '\'' {
						i++
						continue
					}
					break
				}
				i++
			}
			sb.WriteString(query[start:i])
			continue
		}

		// 4. Double-quoted identifier ("...", handles "")
		if ch == '"' {
			start := i
			i++
			for i < n {
				if query[i] == '"' {
					i++
					if i < n && query[i] == '"' {
						i++
						continue
					}
					break
				}
				i++
			}
			sb.WriteString(query[start:i])
			continue
		}

		// 5. Dollar-quoted string ($$...$$ or $tag$...$tag$, not inside an unquoted identifier)
		if ch == '$' && (i == 0 || !isTagPart(query[i-1])) {
			if tag, ok := parseDollarTag(query[i:]); ok {
				start := i
				i += len(tag)
				if idx := strings.Index(query[i:], tag); idx >= 0 {
					i += idx + len(tag)
				} else {
					i = n
				}
				sb.WriteString(query[start:i])
				continue
			}
		}

		// 6. Placeholder '?' (or escaped '??' -> literal '?' for JSONB operators)
		if ch == '?' {
			if i+1 < n && query[i+1] == '?' {
				sb.WriteByte('?')
				i += 2
				continue
			}
			sb.WriteByte('$')
			sb.WriteString(strconv.Itoa(paramIndex))
			paramIndex++
			i++
			continue
		}

		sb.WriteByte(ch)
		i++
	}

	return sb.String()
}

// parseDollarTag checks if s starts with a PostgreSQL dollar-quote tag ($$ or $ident$).
func parseDollarTag(s string) (string, bool) {
	if len(s) < 2 || s[0] != '$' {
		return "", false
	}
	if s[1] == '$' {
		return "$$", true
	}
	// Tag identifier must start with ASCII letter or '_'
	if !isTagStart(s[1]) {
		return "", false
	}
	for i := 2; i < len(s); i++ {
		if s[i] == '$' {
			return s[:i+1], true
		}
		if !isTagPart(s[i]) {
			return "", false
		}
	}
	return "", false
}

func isTagStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func isTagPart(b byte) bool {
	return isTagStart(b) || (b >= '0' && b <= '9')
}

// newBinder returns the appropriate Binder implementation for the specified Dialect.
// It falls back to standard SQLite3 (pass-through) by default.
func newBinder(dialect Dialect) Binder {
	switch dialect {
	case DialectPostgres:
		return &postgresBinder{}
	case DialectSQLite3:
		fallthrough
	default:
		return &sqliteBinder{}
	}
}
