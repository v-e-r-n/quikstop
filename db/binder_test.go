package db

import (
	"testing"
)

func TestRebind(t *testing.T) {
	tests := []struct {
		name     string
		dialect  Dialect
		query    string
		expected string
	}{
		{
			name:     "SQLite3 pass-through",
			dialect:  DialectSQLite3,
			query:    "SELECT * FROM users WHERE id = ? AND email = ?",
			expected: "SELECT * FROM users WHERE id = ? AND email = ?",
		},
		{
			name:     "Postgres simple binding",
			dialect:  DialectPostgres,
			query:    "SELECT * FROM users WHERE id = ? AND email = ?",
			expected: "SELECT * FROM users WHERE id = $1 AND email = $2",
		},
		{
			name:     "Postgres ignore quoted question mark",
			dialect:  DialectPostgres,
			query:    "SELECT * FROM users WHERE name = 'Is this a question?' AND email = ?",
			expected: "SELECT * FROM users WHERE name = 'Is this a question?' AND email = $1",
		},
		{
			name:     "Postgres ignore double quoted string",
			dialect:  DialectPostgres,
			query:    `SELECT * FROM users WHERE name = "what?" AND email = ?`,
			expected: `SELECT * FROM users WHERE name = "what?" AND email = $1`,
		},
		{
			name:     "Postgres ignore escaped single quotes in E-string",
			dialect:  DialectPostgres,
			query:    "SELECT * FROM users WHERE name = E'escaped \\' quote?' AND id = ?",
			expected: "SELECT * FROM users WHERE name = E'escaped \\' quote?' AND id = $1",
		},
		{
			name:     "Postgres standard conforming trailing backslash in single-quoted string",
			dialect:  DialectPostgres,
			query:    `SELECT * FROM files WHERE path = 'C:\' AND id = ?`,
			expected: `SELECT * FROM files WHERE path = 'C:\' AND id = $1`,
		},
		{
			name:     "Postgres ignore line comments and block comments",
			dialect:  DialectPostgres,
			query:    "SELECT * FROM users -- why?\nWHERE /* nested /* ? */ ? */ id = ? AND email = ?",
			expected: "SELECT * FROM users -- why?\nWHERE /* nested /* ? */ ? */ id = $1 AND email = $2",
		},
		{
			name:     "Postgres ignore dollar-quoted strings",
			dialect:  DialectPostgres,
			query:    "SELECT $$what?$$, $tag$who?$tag$ FROM users WHERE id = ?",
			expected: "SELECT $$what?$$, $tag$who?$tag$ FROM users WHERE id = $1",
		},
		{
			name:     "Postgres preserve doubled single-quote and escaped JSONB ??",
			dialect:  DialectPostgres,
			query:    "SELECT * FROM docs WHERE title = 'it''s?' AND meta ?? ? AND id = ?",
			expected: "SELECT * FROM docs WHERE title = 'it''s?' AND meta ? $1 AND id = $2",
		},
		{
			name:     "Postgres backslash outside quotes does not eat placeholder",
			dialect:  DialectPostgres,
			query:    `SELECT 'foo\\' FROM t WHERE id = ?`,
			expected: `SELECT 'foo\\' FROM t WHERE id = $1`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := newBinder(tt.dialect)
			actual := b.Rebind(tt.query)
			if actual != tt.expected {
				t.Errorf("expected:\n%s\ngot:\n%s", tt.expected, actual)
			}
		})
	}
}
