// Copyright (C) 2023 Jonathan Giannuzzi <jonathan@giannuzzi.me>.
//
// Use of this source code is governed by an MIT-style
// license that can be found in the LICENSE file.

//go:build cgo
// +build cgo

package sqlite3

/*
#ifndef USE_LIBSQLITE3
#include "sqlite3-binding.h"
#else
#include <sqlite3.h>
#endif
#include <stdlib.h>
*/
import "C"

import (
	"fmt"
	"net/url"
	"strings"
	"sync"
	"unsafe"
)

// Encryption is provided by SQLite3MultipleCiphers. It is bundled into this
// package by default, but a build using the libsqlite3 tag links against a
// system library that may or may not provide it, since SQLite3MultipleCiphers
// is also distributed as a drop-in replacement for the stock SQLite shared
// library. Availability is therefore a property of the library in use at run
// time, not of the build tags, and is probed with cipherSupportQuery.
//
// Getting this wrong is silent: the cipher pragmas and URI parameters are
// unknown to a stock SQLite build, which ignores unknown pragmas and URI
// parameters without raising an error, so the database would be created
// entirely in plaintext while the caller sees success.

// cipherSupportQuery succeeds only when the SQLite library in use provides
// SQLite3MultipleCiphers. The function is registered by the encryption
// extension, so a stock SQLite build fails to prepare this statement with
// "no such function".
const cipherSupportQuery = "SELECT sqlite3mc_version();"

var (
	cipherSupportOnce sync.Once
	cipherSupport     bool
)

// hasCipherSupport reports whether the SQLite library in use provides
// SQLite3MultipleCiphers.
//
// The probe runs against a private in-memory database rather than the caller's
// connection, for two reasons: the answer is a property of the linked library
// and so is the same for every connection, and querying a database that is
// encrypted but not yet keyed fails with "file is not a database", which would
// make the probe report a missing library whenever an existing encrypted file
// is reopened.
func hasCipherSupport() bool {
	cipherSupportOnce.Do(func() {
		name := C.CString(":memory:")
		defer C.free(unsafe.Pointer(name))

		var db *C.sqlite3
		rv := C.sqlite3_open_v2(name, &db, C.SQLITE_OPEN_READWRITE|C.SQLITE_OPEN_CREATE, nil)
		if db != nil {
			defer C.sqlite3_close_v2(db)
		}
		if rv != C.SQLITE_OK {
			return
		}

		query := C.CString(cipherSupportQuery)
		defer C.free(unsafe.Pointer(query))
		cipherSupport = C.sqlite3_exec(db, query, nil, nil, nil) == C.SQLITE_OK
	})
	return cipherSupport
}

// cipherKeyParams are the DSN parameters that supply an encryption key.
//
// The underscore-prefixed form is parsed by this driver and applied as a
// pragma. The unprefixed forms are read directly from the URI by
// SQLite3MultipleCiphers, because the query string is passed through to
// sqlite3_open_v2 for file: DSNs.
var cipherKeyParams = []string{
	"_key",
	"key",
	"hexkey",
	"textkey",
}

// cipherConfigParams are the DSN parameters that select or configure the
// encryption scheme. They have no effect on their own, because
// SQLite3MultipleCiphers only acts on the cipher configuration when a key is
// set.
//
// The unprefixed entries are the cipher parameter names of the bundled
// version, which SQLite3MultipleCiphers looks up in the URI one by one as it
// walks the parameter table of the selected cipher. They are taken from the
// CipherParams tables in sqlite3-binding.c (mcAES128Params, mcAES256Params,
// mcChaCha20Params, mcSQLCipherParams, mcRC4Params, mcAscon128Params,
// mcAegisParams and commonParams), plus cipher_salt, which is read directly.
// Revisit this list when the amalgamation is upgraded.
var cipherConfigParams = []string{
	"_cipher",
	"_hmac_check",
	"_hmac_use",
	"_kdf_iter",
	"_legacy",
	"_legacy_page_size",
	"_mc_legacy_wal",
	"_plaintext_header_size",
	"algorithm",
	"cipher",
	"cipher_salt",
	"fast_kdf_iter",
	"hmac_algorithm",
	"hmac_algorithm_compat",
	"hmac_check",
	"hmac_pgno",
	"hmac_salt_mask",
	"hmac_use",
	"kdf_algorithm",
	"kdf_iter",
	"legacy",
	"legacy_page_size",
	"mc_legacy_wal",
	"mcost",
	"pcost",
	"plaintext_header_size",
	"tcost",
}

// hasCipherParams reports whether the DSN asks for encryption in any form, and
// so whether the SQLite library in use must provide SQLite3MultipleCiphers.
func hasCipherParams(params url.Values) bool {
	for _, name := range cipherKeyParams {
		if _, ok := params[name]; ok {
			return true
		}
	}
	for _, name := range cipherConfigParams {
		if _, ok := params[name]; ok {
			return true
		}
	}
	return false
}

// cipherVFSName is the name SQLite3MultipleCiphers gives the VFS shims that
// carry its codec. sqlite3mc_vfs_create always names a shim with this prefix
// followed by "-" and the name of the real VFS it wraps, and the library
// installs one as the default VFS when it initialises. A DSN that selects no
// VFS therefore gets encryption support, and one that names a stock VFS such
// as "unix" or "memdb" opts out of it.
const cipherVFSName = "multipleciphers"

// isCipherVFS reports whether a VFS selected by name carries the
// SQLite3MultipleCiphers codec.
func isCipherVFS(name string) bool {
	return name == cipherVFSName || strings.HasPrefix(name, cipherVFSName+"-")
}

// nativeCipherParamIn returns the name of the first parameter in params that
// SQLite3MultipleCiphers reads for itself, or the empty string if there is
// none. The driver's own parameters are underscore-prefixed; the native ones
// never are.
func nativeCipherParamIn(params url.Values) string {
	for _, names := range [][]string{cipherKeyParams, cipherConfigParams} {
		for _, name := range names {
			if strings.HasPrefix(name, "_") {
				continue
			}
			if _, ok := params[name]; ok {
				return name
			}
		}
	}
	return ""
}

// checkCipherParams rejects DSNs that ask for encryption in a way that would
// quietly produce an unencrypted, or differently encrypted, database: a native
// parameter the driver is about to discard, an empty or duplicate key, a
// malformed hex key, cipher configuration split across incompatible phases, or
// a cipher configuration with no key to apply it to.
//
// isFileURI reports whether the DSN is a file: URI. Only those keep their
// query string; the driver removes it from every other DSN before opening the
// database, so a native parameter there never reaches SQLite3MultipleCiphers.
// A native key would leave the database unencrypted, and a native cipher
// setting given alongside _key would leave the cipher at its default while the
// database is encrypted regardless.
func checkCipherParams(params url.Values, isFileURI bool) error {
	if !isFileURI {
		if name := nativeCipherParamIn(params); name != "" {
			return fmt.Errorf("Invalid DSN: %s only takes effect in a file: URI, because the query string is removed from other DSNs before the database is opened", name)
		}
	}

	// SQLite3MultipleCiphers reads these values as C strings, so a NUL ends
	// the value wherever it appears: the native key parameter is measured with
	// sqlite3Strlen30 and textkey is passed with a length of -1, while _key is
	// interpolated into a pragma that cgo passes on as a C string. A leading
	// NUL therefore keys the database with nothing at all, and an embedded one
	// truncates the key to its first segment. url.ParseQuery turns %00 into a
	// NUL, which is not an empty Go string and so survives every other check
	// here.
	for _, names := range [][]string{cipherKeyParams, cipherConfigParams} {
		for _, name := range names {
			for _, value := range params[name] {
				if strings.ContainsRune(value, 0) {
					return fmt.Errorf("Invalid DSN: %s contains a NUL byte, which SQLite reads as the end of the value", name)
				}
			}
		}
	}

	// A VFS named in the DSN replaces the default one, and only the shims
	// SQLite3MultipleCiphers installs carry its codec. Naming a stock VFS
	// therefore opts out of encryption. The pragma paths surface this as
	// "Encryption is not supported by the VFS", but a native key is applied
	// inside sqlite3_open_v2, which discards that error and writes the
	// database in plaintext.
	if vfs := params.Get("vfs"); vfs != "" && !isCipherVFS(vfs) && hasCipherParams(params) {
		return fmt.Errorf("Invalid DSN: vfs=%s carries no encryption codec; use vfs=%s-%s, or omit vfs to use the default", vfs, cipherVFSName, vfs)
	}

	keyParam := ""
	nativeKey := ""
	for _, name := range cipherKeyParams {
		values, ok := params[name]
		if !ok {
			continue
		}
		for _, value := range values {
			if value == "" {
				return fmt.Errorf("Invalid DSN: %s is empty, omit it entirely to open an unencrypted database", name)
			}
			if name == "hexkey" && !isHexKey(value) {
				return fmt.Errorf("Invalid DSN: hexkey must be an even number of hexadecimal digits")
			}
		}
		if len(values) > 1 {
			return fmt.Errorf("Invalid DSN: %s is specified more than once", name)
		}
		if keyParam != "" {
			return fmt.Errorf("Invalid DSN: cannot combine %s and %s; specify only one encryption key", keyParam, name)
		}
		keyParam = name
		if name != "_key" {
			nativeKey = name
		}
	}
	if keyParam != "" {
		driverConfig := ""
		nativeConfig := ""
		for _, config := range cipherConfigParams {
			if _, ok := params[config]; !ok {
				continue
			}
			if strings.HasPrefix(config, "_") {
				if driverConfig == "" {
					driverConfig = config
				}
			} else if nativeConfig == "" {
				nativeConfig = config
			}
		}
		// Native URI keys are applied inside sqlite3_open_v2. Driver cipher
		// configuration is applied later as PRAGMAs, so it cannot configure
		// that key.
		if nativeKey != "" && driverConfig != "" {
			return fmt.Errorf("Invalid DSN: %s is applied after native URI key %s; use _key with driver cipher configuration, or native URI configuration with the native key", driverConfig, nativeKey)
		}
		// Native URI cipher configuration runs inside sqlite3_open_v2 against
		// the URI's cipher (or the default cipher when none is in the URI),
		// whereas driver cipher PRAGMAs run afterward. Mixing the two phases
		// can apply URI parameters to the wrong cipher or overwrite them with a
		// later PRAGMA.
		if driverConfig != "" && nativeConfig != "" {
			return fmt.Errorf("Invalid DSN: cannot mix driver cipher configuration (%s) and native URI cipher configuration (%s); configure encryption entirely with underscore-prefixed options or entirely with native URI options", driverConfig, nativeConfig)
		}
		return nil
	}
	for _, name := range cipherConfigParams {
		if _, ok := params[name]; ok {
			return fmt.Errorf("Invalid DSN: %s requires a key, otherwise the database is not encrypted", name)
		}
	}
	return nil
}

// isHexKey reports whether value is usable as a native hexkey parameter.
//
// SQLite3MultipleCiphers validates PRAGMA hexkey but not the URI parameter of
// the same name: sqlite3mcCodecQueryParameters decodes until the first
// character that is not a hex digit and keys the database with whatever it
// decoded. "Z" therefore yields a zero-length key and no encryption, and an
// odd number of digits silently discards the last one.
func isHexKey(value string) bool {
	if len(value) == 0 || len(value)%2 != 0 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch {
		case c >= '0' && c <= '9':
		case c >= 'a' && c <= 'f':
		case c >= 'A' && c <= 'F':
		default:
			return false
		}
	}
	return true
}
