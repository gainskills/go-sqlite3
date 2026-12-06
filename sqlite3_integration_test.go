//go:build cgo

package sqlite3

import (
	"database/sql"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestQueryTimeExpandedLayout(t *testing.T) {
	previous := SQLiteTimestampFormats
	layout := strings.Repeat("January", 20)
	SQLiteTimestampFormats = []string{layout}
	t.Cleanup(func() { SQLiteTimestampFormats = previous })
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	stamp := time.Date(2026, time.September, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name  string
		value any
		want  any
	}{
		{"shortText", "end", "end"},
		{"longText", strings.Repeat("x", 64), strings.Repeat("x", 64)},
		{"blob", []byte(strings.Repeat("x", 64)), []byte(strings.Repeat("x", 64))},
		{"time", stamp, stamp.Format(layout)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got string
			var suffix any
			if err := db.QueryRow("SELECT ?, ?", stamp, tc.value).Scan(&got, &suffix); err != nil {
				t.Fatal(err)
			}
			if got != stamp.Format(layout) || !reflect.DeepEqual(suffix, tc.want) {
				t.Fatalf("timestamp or adjacent argument corrupted: got %q, %#v", got, suffix)
			}
		})
	}
}

func TestQueryTimeEmptyLayout(t *testing.T) {
	previous := SQLiteTimestampFormats
	SQLiteTimestampFormats = []string{""}
	t.Cleanup(func() { SQLiteTimestampFormats = previous })
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var got any
	if err := db.QueryRow("SELECT ?", time.Now()).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "" {
		t.Fatalf("got %#v, want empty text", got)
	}
}
