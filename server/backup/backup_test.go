package backup

import (
	tar "archive/tar"
	gzip "compress/gzip"
	json "encoding/json"
	errors "errors"
	os "os"
	filepath "path/filepath"
	strings "strings"
	testing "testing"
	time "time"

	config "ipb/server/config"
	db "ipb/server/db"
	encryption "ipb/server/encryption"
	instances "ipb/server/instances"
	models "ipb/server/models"
)

// What these pin down: a backup comes back whole, leaves the key out unless
// asked, is refused rather than half-restored when the key or the file is
// wrong, and a restore keeps what it replaced.

func testConfig( t *testing.T ) ( cfg *config.Config ) {
	t.Helper()
	directory := t.TempDir()
	cfg = &config.Config{
		ProjectName:   "Test",
		ConfigFile:    filepath.Join( directory , "config.yaml" ),
		SecretFile:    filepath.Join( directory , "secret.key" ),
		AppDir:        directory,
		DatabasePath:  filepath.Join( directory , "app.db" ),
		StorageDir:    filepath.Join( directory , "storage" ),
		Instances:     config.InstancesConfig{ MaxOpen: 2 },
		SecretKey:     encryption.GenerateKeyHex(),
		EncryptAtRest: true,
		Backups:       config.BackupsConfig{ Dir: filepath.Join( directory , "backups" ) , Interval: 24 * time.Hour , Keep: 2 , Enabled: true },
	}
	if err := os.WriteFile( cfg.ConfigFile , []byte( "app:\n  name: Test\n" ) , 0o600 ); err != nil { t.Fatal( err ) }
	return
}

// openManager opens control.db and the instances under cfg, and closes them
// when the test ends (Close more than once is harmless).
func openManager( t *testing.T , cfg *config.Config ) ( manager *instances.Manager ) {
	t.Helper()
	manager , err := instances.Open( cfg )
	if err != nil { t.Fatal( err ) }
	t.Cleanup( func() { manager.Close() } )
	return
}

// newInstance makes an instance and puts the storage test file in its storage.
// release gives the instance back: call it before closing the manager, or the
// instance stays open (calling it twice is harmless).
func newInstance( t *testing.T , manager *instances.Manager , name string ) ( iid string , store *db.Store , release func() ) {
	t.Helper()
	instance , err := manager.Create( name )
	if err != nil { t.Fatal( err ) }
	iid = instance.IID
	store , release , err = manager.Acquire( iid )
	if err != nil { t.Fatal( err ) }
	t.Cleanup( release )
	photos := filepath.Join( store.StorageDir() , "photos" )
	if err = os.MkdirAll( photos , 0o700 ); err != nil { t.Fatal( err ) }
	if err = os.WriteFile( filepath.Join( photos , "a.txt" ) , []byte( "original" ) , 0o600 ); err != nil { t.Fatal( err ) }
	return
}

// userNames opens the deployment fresh, as a server start would, and lists
// one instance's accounts.
func userNames( t *testing.T , cfg *config.Config , iid string ) ( names []string ) {
	t.Helper()
	manager , err := instances.Open( cfg )
	if err != nil { t.Fatal( err ) }
	defer manager.Close()
	store , release , err := manager.Acquire( iid )
	if err != nil { t.Fatal( err ) }
	defer release()
	users , err := models.ListUsers( store )
	if err != nil { t.Fatal( err ) }
	for _ , user := range users {
		names = append( names , user.DisplayName )
	}
	return
}

func contains( names []string , wanted string ) ( result bool ) {
	for _ , name := range names {
		if name == wanted { result = true }
	}
	return
}

func members( t *testing.T , source string ) ( names map[string]bool ) {
	t.Helper()
	handle , err := os.Open( source )
	if err != nil { t.Fatal( err ) }
	defer handle.Close()
	zipped , err := gzip.NewReader( handle )
	if err != nil { t.Fatal( err ) }
	archive := tar.NewReader( zipped )
	names = map[string]bool{}
	for {
		header , next_err := archive.Next()
		if next_err != nil { return }
		names[ header.Name ] = true
	}
}

// writeTar makes an archive by hand, for the ones Create would never make.
func writeTar( t *testing.T , destination string , entries []tar.Header ) {
	t.Helper()
	output , err := os.Create( destination )
	if err != nil { t.Fatal( err ) }
	defer output.Close()
	zipped := gzip.NewWriter( output )
	archive := tar.NewWriter( zipped )
	for index := range entries {
		if err := archive.WriteHeader( &entries[ index ] ); err != nil { t.Fatal( err ) }
		if entries[ index ].Size > 0 {
			if _ , err := archive.Write( make( []byte , entries[ index ].Size ) ); err != nil { t.Fatal( err ) }
		}
	}
	archive.Close()
	zipped.Close()
}

// writeTarBodies makes an archive by hand with real contents, in the order given.
func writeTarBodies( t *testing.T , destination string , bodies map[string][]byte , order []string ) {
	t.Helper()
	output , err := os.Create( destination )
	if err != nil { t.Fatal( err ) }
	defer output.Close()
	zipped := gzip.NewWriter( output )
	archive := tar.NewWriter( zipped )
	for _ , name := range order {
		body := bodies[ name ]
		if err := archive.WriteHeader( &tar.Header{ Name: name , Typeflag: tar.TypeReg , Mode: 0o600 , Size: int64( len( body ) ) } ); err != nil { t.Fatal( err ) }
		if _ , err := archive.Write( body ); err != nil { t.Fatal( err ) }
	}
	archive.Close()
	zipped.Close()
}

func TestBackupLeavesTheKeyOutUnlessAsked( t *testing.T ) {
	cfg := testConfig( t )
	manager := openManager( t , cfg )
	iid , _ , _ := newInstance( t , manager , "North" )

	plain , err := Create( manager , cfg , Options{} )
	if err != nil { t.Fatal( err ) }
	names := members( t , plain.Path )
	for _ , wanted := range []string{ "manifest.json" , "control.db" , "instances/" + iid + "/app.db" , "config.yaml" , "instances/" + iid + "/storage/photos/a.txt" } {
		if names[ wanted ] == false { t.Errorf( "%s is missing from the backup: %v" , wanted , names ) }
	}
	if plain.Manifest.Format != 2 || len( plain.Manifest.Instances ) != 1 || plain.Manifest.Instances[ 0 ] != iid {
		t.Fatalf( "manifest: %+v" , plain.Manifest )
	}
	if names[ "secret.key" ] || plain.Manifest.ContainsKey {
		t.Fatal( "a plain backup holds the key" )
	}
	if plain.Manifest.KeyFingerprint != encryption.KeyFingerprint( cfg.SecretKey ) || strings.Contains( cfg.SecretKey , plain.Manifest.KeyFingerprint ) {
		t.Fatalf( "fingerprint %q" , plain.Manifest.KeyFingerprint )
	}
	info , err := os.Stat( plain.Path )
	if err != nil { t.Fatal( err ) }
	if info.Mode().Perm() != 0o600 { t.Fatalf( "backup is mode %o" , info.Mode().Perm() ) }

	keyed , err := Create( manager , cfg , Options{ Out: filepath.Join( t.TempDir() , "with-key.tar.gz" ) , IncludeKey: true } )
	if err != nil { t.Fatal( err ) }
	if members( t , keyed.Path )[ "secret.key" ] == false || keyed.Manifest.ContainsKey == false {
		t.Fatal( "-include-key did not include the key" )
	}
}

func TestBackupHoldsEveryInstanceAndOnlyItsOwnFiles( t *testing.T ) {
	cfg := testConfig( t )
	manager := openManager( t , cfg )
	north , _ , _ := newInstance( t , manager , "North" )
	south , south_store , _ := newInstance( t , manager , "South" )
	if err := os.WriteFile( filepath.Join( south_store.StorageDir() , "only-south.txt" ) , []byte( "s" ) , 0o600 ); err != nil { t.Fatal( err ) }

	made , err := Create( manager , cfg , Options{} )
	if err != nil { t.Fatal( err ) }
	names := members( t , made.Path )
	for _ , iid := range []string{ north , south } {
		if names[ "instances/" + iid + "/app.db" ] == false { t.Errorf( "%s has no database in %v" , iid , names )  }
	}
	if names[ "instances/" + south + "/storage/only-south.txt" ] == false || names[ "instances/" + north + "/storage/only-south.txt" ] {
		t.Fatalf( "storage is not kept per instance: %v" , names )
	}
}

func TestRestoreBringsTheDataBackAndKeepsWhatItReplaced( t *testing.T ) {
	cfg := testConfig( t )
	manager := openManager( t , cfg )
	iid , store , release := newInstance( t , manager , "North" )
	if _ , err := models.CreateUser( store , "Before" , models.RoleUser ); err != nil { t.Fatal( err ) }
	made , err := Create( manager , cfg , Options{} )
	if err != nil { t.Fatal( err ) }
	if _ , err := models.CreateUser( store , "After" , models.RoleUser ); err != nil { t.Fatal( err ) }
	photo := filepath.Join( store.StorageDir() , "photos" , "a.txt" )
	os.WriteFile( photo , []byte( "changed" ) , 0o600 )

	// A server holding control.db stops a restore cold.
	if _ , err := Restore( cfg , RestoreOptions{ From: made.Path } ); errors.Is( err , ErrServerRunning ) == false {
		t.Fatalf( "restore under a running manager: %v" , err )
	}
	release()
	manager.Close()

	result , err := Restore( cfg , RestoreOptions{ From: made.Path } )
	if err != nil { t.Fatal( err ) }
	if result.Rekeyed { t.Fatal( "same key, but it was rekeyed" ) }

	names := userNames( t , cfg , iid )
	if contains( names , "Before" ) == false || contains( names , "After" ) { t.Fatalf( "restored users: %v" , names ) }
	body , err := os.ReadFile( photo )
	if err != nil || string( body ) != "original" { t.Fatalf( "restored storage: %q %v" , body , err ) }

	saved , err := os.ReadFile( filepath.Join( result.SavedInstances , iid , "storage" , "photos" , "a.txt" ) )
	if err != nil || string( saved ) != "changed" { t.Fatalf( "kept storage: %q %v" , saved , err ) }
	if _ , err := os.Stat( result.SavedDatabase ); err != nil { t.Fatal( err ) }
	if result.SavedConfig == "" { t.Fatal( "the backup's config.yaml was not left to compare" ) }
}

func TestRestoreRefusesTheWrongKeyBeforeTouchingAnything( t *testing.T ) {
	cfg := testConfig( t )
	manager := openManager( t , cfg )
	iid , store , release := newInstance( t , manager , "North" )
	if _ , err := models.CreateUser( store , "Kept" , models.RoleUser ); err != nil { t.Fatal( err ) }
	made , err := Create( manager , cfg , Options{} )
	if err != nil { t.Fatal( err ) }
	release()
	manager.Close()

	original := cfg.SecretKey
	cfg.SecretKey = encryption.GenerateKeyHex()
	if _ , err := Restore( cfg , RestoreOptions{ From: made.Path } ); err == nil || strings.Contains( err.Error() , "different key" ) == false {
		t.Fatalf( "no key given: %v" , err )
	}
	wrong := filepath.Join( t.TempDir() , "wrong.key" )
	os.WriteFile( wrong , []byte( encryption.GenerateKeyHex() + "\n" ) , 0o600 )
	if _ , err := Restore( cfg , RestoreOptions{ From: made.Path , KeyFile: wrong } ); err == nil || strings.Contains( err.Error() , "not the key" ) == false {
		t.Fatalf( "wrong key given: %v" , err )
	}

	// Nothing moved: the same databases still open under their own key.
	cfg.SecretKey = original
	names := userNames( t , cfg , iid )
	if contains( names , "Kept" ) == false { t.Fatalf( "users after refusals: %v" , names ) }
	entries , _ := os.ReadDir( cfg.AppDir )
	for _ , entry := range entries {
		if strings.Contains( entry.Name() , "before-restore" ) || strings.HasPrefix( entry.Name() , ".restore-" ) {
			t.Fatalf( "a refused restore left %s behind" , entry.Name() )
		}
	}
}

// A backup from another key comes back on the current one, two-factor
// secret included, so secret.key itself never has to change.
func TestRestoreMovesAnOldBackupOntoTheCurrentKey( t *testing.T ) {
	cfg := testConfig( t )
	manager := openManager( t , cfg )
	iid , store , release := newInstance( t , manager , "North" )
	user , err := models.CreateUser( store , "Second factor" , models.RoleUser )
	if err != nil { t.Fatal( err ) }
	secret , err := models.StartTwoFactorSetup( store , user.ID )
	if err != nil { t.Fatal( err ) }
	made , err := Create( manager , cfg , Options{} )
	if err != nil { t.Fatal( err ) }
	release()
	manager.Close()

	old_key := filepath.Join( t.TempDir() , "secret.key.retired" )
	os.WriteFile( old_key , []byte( cfg.SecretKey + "\n" ) , 0o600 )
	cfg.SecretKey = encryption.GenerateKeyHex()

	result , err := Restore( cfg , RestoreOptions{ From: made.Path , KeyFile: old_key } )
	if err != nil { t.Fatal( err ) }
	if result.Rekeyed == false { t.Fatal( "not moved onto the current key" ) }

	reopened := openManager( t , cfg )
	reopened_store , release , err := reopened.Acquire( iid )
	if err != nil { t.Fatal( err ) }
	defer release()
	stored , err := models.GetUser( reopened_store , user.ID )
	if err != nil { t.Fatal( err ) }
	_ = stored
	opened , err := encryption.ChaChaDecryptBase64String( encryption.SubKey( reopened_store.Root() , encryption.PurposeTOTP ) , stored.TOTPPending )
	if err != nil || opened != secret { t.Fatalf( "two-factor secret after the move: %q %v" , opened , err ) }
}

func TestRestoreUsesAKeyPackedInTheBackup( t *testing.T ) {
	cfg := testConfig( t )
	manager := openManager( t , cfg )
	iid , store , release := newInstance( t , manager , "North" )
	if _ , err := models.CreateUser( store , "Packed" , models.RoleUser ); err != nil { t.Fatal( err ) }
	made , err := Create( manager , cfg , Options{ IncludeKey: true } )
	if err != nil { t.Fatal( err ) }
	release()
	manager.Close()

	cfg.SecretKey = encryption.GenerateKeyHex()
	if _ , err := Restore( cfg , RestoreOptions{ From: made.Path } ); err != nil { t.Fatal( err ) }
	if names := userNames( t , cfg , iid ); contains( names , "Packed" ) == false { t.Fatalf( "users: %v" , names ) }
}

// A format 1 backup, from before instances, goes back where a server from
// then kept its files, and the next start moves it into an instance.
func TestRestoreOfAFormatOneBackupIsMovedIntoAnInstance( t *testing.T ) {
	cfg := testConfig( t )
	store , err := db.Open( cfg )
	if err != nil { t.Fatal( err ) }
	// The first account is the owner; the member is who the instance keeps.
	if _ , err = models.CreateUser( store , "Owner" , models.RoleAdmin ); err != nil { t.Fatal( err ) }
	if _ , err = models.CreateUser( store , "Legacy" , models.RoleUser ); err != nil { t.Fatal( err ) }
	store.Close()
	database , err := os.ReadFile( cfg.DatabasePath )
	if err != nil { t.Fatal( err ) }
	version := db.LatestSchemaVersion()
	manifest , _ := json.Marshal( Manifest{ Format: 1 , App: "Test" , CreatedAt: time.Now().UTC() , SchemaVersion: version , EncryptAtRest: true , KeyFingerprint: encryption.KeyFingerprint( cfg.SecretKey ) } )

	source := filepath.Join( t.TempDir() , "format1.tar.gz" )
	writeTarBodies( t , source , map[string][]byte{
		"manifest.json":        manifest,
		"app.db":               database,
		"storage/photos/a.txt": []byte( "original" ),
	} , []string{ "manifest.json" , "app.db" , "storage/photos/a.txt" } )
	os.Remove( cfg.DatabasePath )

	result , err := Restore( cfg , RestoreOptions{ From: source } )
	if err != nil { t.Fatal( err ) }
	if result.Manifest.Format != 1 { t.Fatalf( "%+v" , result.Manifest ) }
	if _ , err = os.Stat( instances.ControlPath( cfg.AppDir ) ); err == nil { t.Fatal( "a format 1 restore made a control.db" ) }
	body , err := os.ReadFile( filepath.Join( cfg.StorageDir , "photos" , "a.txt" ) )
	if err != nil || string( body ) != "original" { t.Fatalf( "restored storage: %q %v" , body , err ) }

	manager := openManager( t , cfg )
	iid , ok := manager.Only()
	if ok == false { t.Fatalf( "instances after the move: %+v" , manager.List() ) }
	moved , release , err := manager.Acquire( iid )
	if err != nil { t.Fatal( err ) }
	defer release()
	users , err := models.ListUsers( moved )
	if err != nil { t.Fatal( err ) }
	found := false
	for _ , user := range users {
		if user.DisplayName == "Legacy" { found = true }
	}
	if found == false { t.Fatalf( "the legacy user is not in the instance: %+v" , users ) }
}

func TestRestoreRefusesEntriesABackupNeverHolds( t *testing.T ) {
	cfg := testConfig( t )
	cases := map[string]tar.Header{
		"parent":          { Name: "../evil" , Typeflag: tar.TypeReg , Mode: 0o600 , Size: 1 },
		"nested":          { Name: "storage/../../evil" , Typeflag: tar.TypeReg , Mode: 0o600 , Size: 1 },
		"absolute":        { Name: "/tmp/evil" , Typeflag: tar.TypeReg , Mode: 0o600 , Size: 1 },
		"stranger":        { Name: "something-else" , Typeflag: tar.TypeReg , Mode: 0o600 , Size: 1 },
		"symlink":         { Name: "storage/link" , Typeflag: tar.TypeSymlink , Linkname: "/etc/passwd" , Mode: 0o600 },
		"instance parent": { Name: "instances/../x" , Typeflag: tar.TypeReg , Mode: 0o600 , Size: 1 },
		"instance deep":   { Name: "instances/../../x" , Typeflag: tar.TypeReg , Mode: 0o600 , Size: 1 },
		"not an id":       { Name: "instances/notanid/app.db" , Typeflag: tar.TypeReg , Mode: 0o600 , Size: 1 },
		"stranger in id":  { Name: "instances/" + instances.NewIID() + "/other.db" , Typeflag: tar.TypeReg , Mode: 0o600 , Size: 1 },
		"instance link":   { Name: "instances/" + instances.NewIID() + "/storage/link" , Typeflag: tar.TypeSymlink , Linkname: "/etc/passwd" , Mode: 0o600 },
	}
	for label , header := range cases {
		source := filepath.Join( t.TempDir() , strings.ReplaceAll( label , " " , "-" ) + ".tar.gz" )
		writeTar( t , source , []tar.Header{ header } )
		if _ , err := Restore( cfg , RestoreOptions{ From: source } ); err == nil {
			t.Errorf( "%s: restored" , label )
		}
	}
	not_a_backup := filepath.Join( t.TempDir() , "plain.txt" )
	os.WriteFile( not_a_backup , []byte( "hello" ) , 0o600 )
	if _ , err := Restore( cfg , RestoreOptions{ From: not_a_backup } ); err == nil {
		t.Error( "a text file restored" )
	}
}

func TestRestoreRefusesANewerFormat( t *testing.T ) {
	staging := t.TempDir()
	encoded , _ := json.Marshal( Manifest{ Format: formatVersion + 1 } )
	os.WriteFile( filepath.Join( staging , manifestName ) , encoded , 0o600 )
	if _ , err := readManifest( staging ); err == nil || strings.Contains( err.Error() , "format" ) == false {
		t.Fatalf( "newer format: %v" , err )
	}
}

func TestRestoreRefusesANewerSchema( t *testing.T ) {
	staging := t.TempDir()
	encoded , _ := json.Marshal( Manifest{ Format: formatVersion , SchemaVersion: db.LatestSchemaVersion() + 1 } )
	os.WriteFile( filepath.Join( staging , manifestName ) , encoded , 0o600 )
	if _ , err := readManifest( staging ); err == nil || strings.Contains( err.Error() , "newer version" ) == false {
		t.Fatalf( "newer schema: %v" , err )
	}
}

func TestScheduledBackupsFollowTheSettings( t *testing.T ) {
	cfg := testConfig( t )
	manager := openManager( t , cfg )
	newInstance( t , manager , "North" )

	clock := time.Date( 2026 , 11 , 5 , 3 , 0 , 0 , 0 , time.UTC )
	now = func() time.Time { return clock }
	defer func() { now = time.Now }()

	cfg.Backups.Enabled = false
	if made , _ , err := RunScheduled( manager , cfg ); err != nil || made != nil {
		t.Fatalf( "off, but ran: %v %v" , made , err )
	}
	cfg.Backups.Enabled = true

	manual , err := Create( manager , cfg , Options{} )
	if err != nil { t.Fatal( err ) }

	for day := 0; day < 4; day++ {
		made , _ , err := RunScheduled( manager , cfg )
		if err != nil || made == nil { t.Fatalf( "day %d: %v %v" , day , made , err ) }
		clock = clock.Add( time.Hour )
		if again , _ , err := RunScheduled( manager , cfg ); err != nil || again != nil {
			t.Fatalf( "day %d: ran again an hour later" , day )
		}
		clock = clock.Add( 23 * time.Hour )
	}

	names := autoBackups( cfg.Backups.Dir )
	if len( names ) != cfg.Backups.Keep { t.Fatalf( "kept %v, want %d" , names , cfg.Backups.Keep ) }
	if names[ 0 ] != "auto-20261108-030000.tar.gz" { t.Fatalf( "newest is %s" , names[ 0 ] ) }
	if _ , err := os.Stat( manual.Path ); err != nil { t.Fatalf( "a backup made by hand was pruned: %v" , err ) }
}
