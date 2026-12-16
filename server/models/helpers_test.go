package models

import (
	os "os"
	strings "strings"
	filepath "path/filepath"
	testing "testing"

	config "ipb/server/config"
	db "ipb/server/db"
	encryption "ipb/server/encryption"
)

// TestMain: see the same function in server/routes/fixture_test.go.
func TestMain( m *testing.M ) {
	encryption.UseCheapBcryptForTests()
	os.Exit( m.Run() )
}

// testStore opens a throwaway database. The Config is built by hand rather
// than through config.Load, which would find and maybe write a real
// config.yaml.
func testStore( t *testing.T ) ( store *db.Store ) {
	t.Helper()
	cfg := &config.Config{ DatabasePath: filepath.Join( t.TempDir() , "test.db" ) , SecretKey: strings.Repeat( "ab" , 32 ) }
	store , err := db.Open( cfg )
	if err != nil { t.Fatal( err ) }
	t.Cleanup( func() { store.Close() } )
	return
}
