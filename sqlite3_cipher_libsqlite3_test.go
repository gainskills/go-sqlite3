// Copyright (C) 2019 Yasuhiro Matsumoto <mattn.jp@gmail.com>.
//
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file.

//go:build cgo && libsqlite3
// +build cgo,libsqlite3

package sqlite3

import (
	"database/sql"
	"os"
	"testing"
)

// TestCipherParamsRejectedWithoutMultipleCiphers asserts that the encryption
// DSN parameters fail loudly when the SQLite library in use does not provide
// SQLite3MultipleCiphers.
//
// Without this check the failure is silent. The cipher pragmas and URI
// parameters are unknown to a stock SQLite build, which ignores both without
// error, so the database is created entirely in plaintext while the caller
// sees success.
//
// SQLite3MultipleCiphers is also distributed as a drop-in replacement for the
// stock SQLite shared library, so a libsqlite3 build may well be linked
// against an encryption-capable library. That is a supported configuration in
// which none of these parameters should be rejected, so the test detects it
// and skips.
func TestCipherParamsRejectedWithoutMultipleCiphers(t *testing.T) {
	fname := TempFilename(t)
	probe, err := sql.Open("sqlite3", "file:"+fname)
	if err != nil {
		os.Remove(fname)
		t.Fatalf("sql.Open: %v", err)
	}
	var version string
	err = probe.QueryRow("SELECT sqlite3mc_version()").Scan(&version)
	probe.Close()
	os.Remove(fname)
	if err == nil {
		t.Skipf("system SQLite library provides encryption (%s); nothing to reject", version)
	}

	params := []string{
		// Parsed by this driver and applied as pragmas.
		"_cipher=sqlcipher",
		"_key=secret",
		"_kdf_iter=1000",
		"_hmac_check=1",
		"_hmac_use=1",
		"_legacy=4",
		"_legacy_page_size=4096",
		"_mc_legacy_wal=1",
		"_plaintext_header_size=32",
		// Read directly from the URI by SQLite3MultipleCiphers, because the
		// query string is passed through to sqlite3_open_v2 for file: DSNs.
		"key=secret",
		"hexkey=53514C697465",
		"textkey=secret",
		"key=secret&cipher=sqlcipher",
		"cipher=sqlcipher",
		"cipher_salt=53514C697465",
		"kdf_iter=1000",
		"fast_kdf_iter=2",
		"kdf_algorithm=2",
		"hmac_algorithm=2",
		"hmac_check=1",
		"hmac_use=1",
		"hmac_pgno=1",
		"legacy=4",
		"legacy_page_size=4096",
		"mc_legacy_wal=1",
		"plaintext_header_size=32",
		"algorithm=2",
	}

	for _, param := range params {
		fname := TempFilename(t)

		db, err := sql.Open("sqlite3", "file:"+fname+"?"+param)
		if err != nil {
			os.Remove(fname)
			t.Errorf("sql.Open(\"sqlite3\", %q): %v", param, err)
			continue
		}
		err = db.Ping()
		db.Close()
		os.Remove(fname)

		if err == nil {
			t.Errorf("%s: expected an error because the SQLite library in use provides no encryption, got nil; the database would be silently unencrypted", param)
		}
	}
}
