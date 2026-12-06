//go:build cgo

package sqlite3

import (
	"database/sql"
	"testing"
	"time"
)

func BenchmarkPreparedTimeBinding(b *testing.B) {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	stmt, err := db.Prepare("SELECT ?")
	if err != nil {
		b.Fatal(err)
	}
	defer stmt.Close()
	stamp := time.Date(2026, time.September, 1, 12, 30, 45, 123456789, time.UTC)
	var got string
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := stmt.QueryRow(stamp).Scan(&got); err != nil {
			b.Fatal(err)
		}
	}
}
