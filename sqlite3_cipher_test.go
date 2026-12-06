// Copyright (C) 2023 Jonathan Giannuzzi <jonathan@giannuzzi.me>.
//
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file.

//go:build cgo && !libsqlite3
// +build cgo,!libsqlite3

package sqlite3

import (
	"bytes"
	"database/sql"
	"fmt"
	"os"
	"runtime"
	"testing"
)

// realVFS is the name of the platform's stock SQLite VFS, which
// SQLite3MultipleCiphers wraps in a shim of its own named after it.
func realVFS() string {
	if runtime.GOOS == "windows" {
		return "win32"
	}
	return "unix"
}

func TestCipher(t *testing.T) {
	ciphers := []string{
		"",
		"aes128cbc",
		"aes256cbc",
		"chacha20",
		"sqlcipher",
		"rc4",
	}
	keys := []string{
		// Passphrase with Key Derivation
		"passphrase",
		// Passphrase with Key Derivation starting with a digit
		"1passphrase",
		// Raw Key Data (Without Key Derivation)
		"x'2DD29CA851E7B56E4697B0E1F08507293D761A05CE4D1B628663F411A8086D99'",
		// Raw Key Data with Explicit Salt (Without Key Derivation)
		"x'98483C6EB40B6C31A448C22A66DED3B5E5E8D5119CAC8327B655C8B5C483648101010101010101010101010101010101'",
	}
	for _, cipher := range ciphers {
		for _, key := range keys {
			fname := TempFilename(t)
			uri := "file:" + fname + "?_key=" + key
			if cipher != "" {
				uri += "&_cipher=" + cipher
			}
			db, err := sql.Open("sqlite3", uri)
			if err != nil {
				os.Remove(fname)
				t.Errorf("sql.Open(\"sqlite3\", %q): %v", uri, err)
				continue
			}

			_, err = db.Exec("CREATE TABLE test (id int)")
			if err != nil {
				db.Close()
				os.Remove(fname)
				t.Errorf("failed creating test table for %q: %v", uri, err)
				continue
			}
			_, err = db.Exec("INSERT INTO test VALUES (1)")
			db.Close()
			if err != nil {
				os.Remove(fname)
				t.Errorf("failed inserting value into test table for %q: %v", uri, err)
				continue
			}

			db, err = sql.Open("sqlite3", "file:"+fname)
			if err != nil {
				os.Remove(fname)
				t.Errorf("sql.Open(\"sqlite3\", %q): %v", "file:"+fname, err)
				continue
			}
			_, err = db.Exec("SELECT id FROM test")
			db.Close()
			if err == nil {
				os.Remove(fname)
				t.Errorf("didn't expect to be able to access the encrypted database %q without a passphrase", fname)
				continue
			}

			badUri := "file:" + fname + "?_key=bogus"
			if cipher != "" {
				badUri += "&_cipher=" + cipher
			}
			db, err = sql.Open("sqlite3", badUri)
			if err != nil {
				os.Remove(fname)
				t.Errorf("sql.Open(\"sqlite3\", %q): %v", badUri, err)
				continue
			}
			_, err = db.Exec("SELECT id FROM test")
			db.Close()
			if err == nil {
				os.Remove(fname)
				t.Errorf("didn't expect to be able to access the encrypted database %q with a bogus passphrase", fname)
				continue
			}

			db, err = sql.Open("sqlite3", uri)
			if err != nil {
				os.Remove(fname)
				t.Errorf("sql.Open(\"sqlite3\", %q): %v", uri, err)
				continue
			}
			_, err = db.Exec("SELECT id FROM test")
			db.Close()
			os.Remove(fname)
			if err != nil {
				t.Errorf("unable to query test table for %q: %v", uri, err)
				continue
			}
		}
	}
}

// TestCipherEncryptsOnDisk asserts directly that the database file is
// encrypted, rather than inferring it from a failed read. Unknown pragmas and
// URI parameters are silent no-ops in SQLite, so a mistyped or unapplied
// cipher setting would otherwise leave the file in plaintext without any error
// being reported.
//
// Both the driver's own _key parameter and the native key parameters that
// SQLite3MultipleCiphers reads straight from the URI are covered, because the
// two take entirely different paths into the library. The driver's parameters
// are also covered on a plain path, where the query string never reaches
// SQLite at all and the pragmas are the only thing carrying the key.
func TestCipherEncryptsOnDisk(t *testing.T) {
	const canary = "PLAINTEXT_CANARY"

	for _, dsn := range []string{
		"file:%s?_key=secret",
		"file:%s?key=secret",
		"file:%s?textkey=secret",
		"file:%s?hexkey=2DD29CA851E7B56E4697B0E1F0850729",
		"%s?_key=secret",
		"file:%s?key=secret&vfs=multipleciphers-" + realVFS(),
	} {
		fname := TempFilename(t)
		uri := fmt.Sprintf(dsn, fname)

		db, err := sql.Open("sqlite3", uri)
		if err != nil {
			os.Remove(fname)
			t.Errorf("sql.Open(\"sqlite3\", %q): %v", uri, err)
			continue
		}
		_, err = db.Exec("CREATE TABLE test (v TEXT)")
		if err == nil {
			_, err = db.Exec("INSERT INTO test VALUES (?)", canary)
		}
		db.Close()
		if err != nil {
			os.Remove(fname)
			t.Errorf("%s: writing to the database: %v", uri, err)
			continue
		}

		raw, err := os.ReadFile(fname)
		os.Remove(fname)
		if err != nil {
			t.Errorf("%s: reading database file: %v", uri, err)
			continue
		}
		if bytes.HasPrefix(raw, []byte("SQLite format 3\x00")) {
			t.Errorf("%s: database file starts with the plaintext SQLite header; it was not encrypted", uri)
		}
		if bytes.Contains(raw, []byte(canary)) {
			t.Errorf("%s: row data is readable in plaintext on disk; the database was not encrypted", uri)
		}
	}
}

// TestCipherRejectsNulInKey covers keys carrying an encoded NUL byte.
// url.ParseQuery decodes %00 into a real NUL, which is not an empty Go string,
// but SQLite3MultipleCiphers reads these values as C strings: the native key
// parameter is measured with sqlite3Strlen30 and textkey is passed with a
// length of -1. A leading NUL therefore yields a zero-length key and no
// encryption, and an embedded one silently truncates the key to its first
// segment, which encrypts with a key the caller never chose.
func TestCipherRejectsNulInKey(t *testing.T) {
	for _, param := range []string{
		"key=%00",
		"textkey=%00",
		"key=%00secret",
		"textkey=%00secret",
		"key=secret%00extra",
		"_key=%00secret",
		"_key=secret%00extra",
	} {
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
			t.Errorf("%s: expected an error for a key containing a NUL byte, got nil; the key is truncated at the NUL and may be empty", param)
		}
	}
}

// TestCipherRejectsVFSWithoutEncryption covers a DSN that selects a stock VFS
// by name. SQLite3MultipleCiphers carries its codec in a VFS shim, which it
// installs as the default VFS, so naming a stock VFS opts out of encryption
// entirely. The _key form is caught by SQLite3MultipleCiphers itself when the
// pragma runs, but a native key is applied inside sqlite3_open_v2, where the
// same error is discarded and the database is simply written in plaintext.
func TestCipherRejectsVFSWithoutEncryption(t *testing.T) {
	for _, param := range []string{
		"key=secret&vfs=" + realVFS(),
		"textkey=secret&vfs=" + realVFS(),
		"_key=secret&vfs=" + realVFS(),
		"_key=secret&_cipher=sqlcipher&vfs=" + realVFS(),
		"key=secret&vfs=memdb",
	} {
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
			t.Errorf("%s: expected an error for a VFS that carries no codec, got nil; the database would be silently unencrypted", param)
		}
	}
}

// TestCipherRejectsNativeParamsWithoutFileURI covers the native parameters on
// a DSN that is not a file: URI. The driver removes the whole query string in
// that case, so SQLite3MultipleCiphers never sees them: a native key silently
// leaves the database unencrypted, and a native cipher setting alongside _key
// silently leaves the cipher at its default while the database does get
// encrypted, which is the more deceptive of the two.
func TestCipherRejectsNativeParamsWithoutFileURI(t *testing.T) {
	for _, param := range []string{
		"key=secret",
		"hexkey=2DD29CA851E7B56E4697B0E1F0850729",
		"textkey=secret",
		"_key=secret&cipher=sqlcipher",
		"_key=secret&kdf_iter=1000",
	} {
		fname := TempFilename(t)

		db, err := sql.Open("sqlite3", fname+"?"+param)
		if err != nil {
			os.Remove(fname)
			t.Errorf("sql.Open(\"sqlite3\", %q): %v", param, err)
			continue
		}
		err = db.Ping()
		db.Close()
		os.Remove(fname)

		if err == nil {
			t.Errorf("%s: expected an error on a DSN that is not a file: URI, got nil; the parameter is stripped before the database is opened", param)
		}
	}
}

// TestCipherRejectsEmptyKey guards against an empty key being treated as "no
// key at all". A DSN built with fmt.Sprintf and an unset environment variable
// would otherwise yield a silently unencrypted database.
func TestCipherRejectsEmptyKey(t *testing.T) {
	for _, param := range []string{"_key=", "key=", "hexkey=", "textkey="} {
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
			t.Errorf("%s: expected an error for an empty key, got nil; the database would be silently unencrypted", param)
		}
	}
}

// TestCipherRejectsCipherWithoutKey covers the same silent-plaintext failure
// as TestCipherRejectsEmptyKey: the cipher configuration parameters only take
// effect when a key is supplied, so using one without a key encrypts nothing
// and can only ever be a mistake.
func TestCipherRejectsCipherWithoutKey(t *testing.T) {
	for _, param := range []string{
		"_cipher=sqlcipher", "_kdf_iter=1000", "_plaintext_header_size=32",
		"cipher=sqlcipher", "kdf_iter=1000", "legacy=4", "hmac_use=1",
		"plaintext_header_size=32", "fast_kdf_iter=2", "kdf_algorithm=2",
	} {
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
			t.Errorf("%s: expected an error without a key, got nil; the database would be silently unencrypted", param)
		}
	}
}

// TestCipherRejectsMalformedHexKey guards the native hexkey parameter, which
// SQLite3MultipleCiphers decodes without validating when it comes from the
// URI: it stops at the first character that is not a hex digit and keys the
// database with however many bytes it managed to decode. A value with no
// leading hex digit yields a zero-length key and therefore no encryption at
// all, and an odd-length value silently drops its last digit.
func TestCipherRejectsMalformedHexKey(t *testing.T) {
	for _, param := range []string{
		"hexkey=Z",    // no hex digits at all: zero-length key
		"hexkey=ABC",  // odd length: last digit silently dropped
		"hexkey=12G4", // truncated at the first non-hex digit
		"hexkey=zz",
	} {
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
			t.Errorf("%s: expected an error for a malformed hex key, got nil; the database may be silently unencrypted", param)
		}
	}
}

// Native URI keys are applied during sqlite3_open_v2, before the driver's
// underscore-prefixed configuration PRAGMAs. Mixing those paths can silently
// encrypt using different settings from those requested.
func TestCipherRejectsLateConfiguration(t *testing.T) {
	for _, param := range []string{
		"key=secret&_cipher=sqlcipher",
		"textkey=secret&_kdf_iter=1000",
		"hexkey=00112233445566778899AABBCCDDEEFF&_legacy=1",
		"key=secret&_plaintext_header_size=32",
	} {
		t.Run(param, func(t *testing.T) {
			fname := TempFilename(t)
			defer os.Remove(fname)
			db, err := sql.Open("sqlite3", "file:"+fname+"?"+param)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if err := db.Ping(); err == nil {
				t.Fatal("expected an error for driver cipher configuration applied after a native URI key")
			}
		})
	}
}

// Native URI cipher configuration runs inside sqlite3_open_v2 against the URI's
// cipher (or the default cipher when none is in the URI), whereas the driver's
// underscore-prefixed PRAGMAs run afterward. Mixing the two phases can apply
// URI parameters to the wrong cipher or overwrite them with a later _legacy or
// duplicate PRAGMA.
func TestCipherRejectsMixedConfiguration(t *testing.T) {
	for _, param := range []string{
		"_key=secret&_cipher=sqlcipher&kdf_iter=1000",
		"_key=secret&_cipher=sqlcipher&fast_kdf_iter=2",
		"_key=secret&cipher=sqlcipher&_legacy=3&kdf_iter=1000",
		"_key=secret&cipher=chacha20&_cipher=sqlcipher",
	} {
		t.Run(param, func(t *testing.T) {
			fname := TempFilename(t)
			defer os.Remove(fname)
			db, err := sql.Open("sqlite3", "file:"+fname+"?"+param)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if err := db.Ping(); err == nil {
				t.Fatal("expected an error when mixing driver and native URI cipher configuration")
			}
		})
	}
}

func TestCipherRejectsMultipleKeys(t *testing.T) {
	for _, param := range []string{
		"key=first&_key=second",
		"key=first&hexkey=00112233445566778899AABBCCDDEEFF",
		"key=first&textkey=second",
		"_key=first&_key=second",
		"key=first&key=second",
	} {
		t.Run(param, func(t *testing.T) {
			fname := TempFilename(t)
			defer os.Remove(fname)
			db, err := sql.Open("sqlite3", "file:"+fname+"?"+param)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if err := db.Ping(); err == nil {
				t.Fatal("expected an error when multiple encryption keys are supplied")
			}
		})
	}
}

func TestCipherConfigurationRoundTrip(t *testing.T) {
	for _, params := range []string{
		"_key=secret&_cipher=sqlcipher&_kdf_iter=1000",
		"key=secret&cipher=sqlcipher&kdf_iter=1000",
		"_key=secret&cipher=sqlcipher&kdf_iter=1000",
	} {
		t.Run(params, func(t *testing.T) {
			fname := TempFilename(t)
			defer os.Remove(fname)
			db, err := sql.Open("sqlite3", "file:"+fname+"?"+params)
			if err != nil {
				t.Fatal(err)
			}
			_, err = db.Exec("CREATE TABLE test (v TEXT); INSERT INTO test VALUES ('stored')")
			db.Close()
			if err != nil {
				t.Fatal(err)
			}
			// Reopening with SQLCipher's default kdf_iter must fail, proving
			// kdf_iter=1000 took effect on disk rather than being ignored on both opens.
			defaultDB, err := sql.Open("sqlite3", "file:"+fname+"?_key=secret&_cipher=sqlcipher")
			if err != nil {
				t.Fatal(err)
			}
			err = defaultDB.QueryRow("SELECT v FROM test").Scan(new(string))
			defaultDB.Close()
			if err == nil {
				t.Fatal("expected reopen with default kdf_iter to fail")
			}
			// Reopen using an unambiguous driver configuration: this verifies
			// the actual on-disk cipher and KDF, not just PRAGMA output.
			db, err = sql.Open("sqlite3", "file:"+fname+"?_key=secret&_cipher=sqlcipher&_kdf_iter=1000")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			var got string
			if err := db.QueryRow("SELECT v FROM test").Scan(&got); err != nil {
				t.Fatal(err)
			}
			if got != "stored" {
				t.Fatalf("got %q, want stored", got)
			}
		})
	}
}
