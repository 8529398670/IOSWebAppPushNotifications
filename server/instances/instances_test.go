package instances

import (
	bytes "bytes"
	errors "errors"
	os "os"
	filepath "path/filepath"
	strings "strings"
	testing "testing"
	time "time"

	bolt "go.etcd.io/bbolt"

	config "ipb/server/config"
	db "ipb/server/db"
	encryption "ipb/server/encryption"
	models "ipb/server/models"
)

func TestMain( m *testing.M ) {
	encryption.UseCheapBcryptForTests()
	os.Exit( m.Run() )
}

func testConfig( t *testing.T ) ( cfg *config.Config ) {
	t.Helper()
	dir := t.TempDir()
	cfg = &config.Config{
		AppDir:        dir,
		DatabasePath:  filepath.Join( dir , config.DatabaseFileName ),
		SecretKey:     strings.Repeat( "ab" , 32 ),
		EncryptAtRest: true,
		Instances:     config.InstancesConfig{ MaxOpen: 2 },
	}
	return
}

func openManager( t *testing.T , cfg *config.Config ) ( manager *Manager ) {
	t.Helper()
	manager , err := Open( cfg )
	if err != nil { t.Fatal( err ) }
	t.Cleanup( func() { manager.Close() } )
	return
}

func acquire( t *testing.T , manager *Manager , iid string ) ( store *db.Store ) {
	t.Helper()
	store , release , err := manager.Acquire( iid )
	if err != nil { t.Fatal( err ) }
	t.Cleanup( release )
	return
}

func TestAnInstanceIsBornWithItsSeatAndNothingElse( t *testing.T ) {
	manager := openManager( t , testConfig( t ) )
	instance , err := manager.Create( "North" )
	if err != nil { t.Fatal( err ) }
	if ValidIID( instance.IID ) == false || instance.Status != StatusActive { t.Fatalf( "%+v" , instance ) }
	store := acquire( t , manager , instance.IID )
	users , err := models.ListUsers( store )
	if err != nil { t.Fatal( err ) }
	if len( users ) != 1 || users[ 0 ].IsSeat() == false || users[ 0 ].IsAdmin() == false { t.Fatalf( "%+v" , users ) }
	owner_id , _ := models.OwnerID( store )
	if owner_id != users[ 0 ].ID { t.Fatal( "the seat is not the instance's owner" ) }
	if store.Scope() != instance.IID || store.AcceptsLegacy() { t.Fatal( "scope" ) }
}

func TestInstancesSeeOnlyThemselves( t *testing.T ) {
	manager := openManager( t , testConfig( t ) )
	north , _ := manager.Create( "North" )
	south , _ := manager.Create( "South" )
	north_store := acquire( t , manager , north.IID )
	south_store := acquire( t , manager , south.IID )
	if _ , err := models.CreateUser( north_store , "Nora" , models.RoleUser ); err != nil { t.Fatal( err ) }
	users , _ := models.ListUsers( south_store )
	for _ , user := range users {
		if user.DisplayName == "Nora" { t.Fatal( "south sees north's account" ) }
	}
}

// A database opened under another instance's root key reads nothing: a
// handle mix-up fails closed (spec INST-11).
func TestAnInstanceFileOpensOnlyUnderItsOwnRoot( t *testing.T ) {
	cfg := testConfig( t )
	manager := openManager( t , cfg )
	north , _ := manager.Create( "North" )
	south , _ := manager.Create( "South" )
	manager.Close()
	foreign , err := db.OpenPath( DatabasePath( cfg.AppDir , north.IID ) , Root( cfg.SecretKey , south.IID ) , true )
	if err != nil { t.Fatal( err ) }
	defer foreign.Close()
	if _ , err = models.ListUsers( foreign ); err == nil { t.Fatal( "north's records opened under south's key" ) }
}

// A credential issued in one instance is refused by another's database, even
// when presented to it directly (spec INST-12).
func TestACredentialWorksOnlyInItsOwnInstance( t *testing.T ) {
	manager := openManager( t , testConfig( t ) )
	north , _ := manager.Create( "North" )
	south , _ := manager.Create( "South" )
	north_store := acquire( t , manager , north.IID )
	south_store := acquire( t , manager , south.IID )
	nora , _ := models.CreateUser( north_store , "Nora" , models.RoleUser )
	credential , _ , err := models.IssueLoginLink( north_store , nora.ID , models.OnceLink( time.Hour ) )
	if err != nil { t.Fatal( err ) }
	if strings.HasPrefix( credential , north.IID + "." ) == false { t.Fatalf( "not scoped: %s" , credential ) }
	if _ , err = models.RedeemLoginToken( south_store , credential , models.SignInRules{ SessionTTL: time.Hour } ); err == nil { t.Fatal( "south redeemed north's link" ) }
	// The same id and secret relabelled as south's is no better.
	swapped := south.IID + strings.TrimPrefix( credential , north.IID )
	if _ , err = models.RedeemLoginToken( south_store , swapped , models.SignInRules{ SessionTTL: time.Hour } ); err == nil { t.Fatal( "south redeemed a relabelled link" ) }
	// Nor the two-part form: no instance made since takes those.
	bare := strings.TrimPrefix( credential , north.IID + "." )
	if _ , err = models.RedeemLoginToken( north_store , bare , models.SignInRules{ SessionTTL: time.Hour } ); err == nil { t.Fatal( "a two-part credential worked in a new instance" ) }
	if _ , err = models.RedeemLoginToken( north_store , credential , models.SignInRules{ SessionTTL: time.Hour } ); err != nil { t.Fatal( err ) }
}

func TestArchiveShutsAnInstanceAndRestoreOpensIt( t *testing.T ) {
	cfg := testConfig( t )
	manager := openManager( t , cfg )
	north , _ := manager.Create( "North" )
	if err := manager.Archive( north.IID ); err != nil { t.Fatal( err ) }
	if _ , _ , err := manager.Acquire( north.IID ); errors.Is( err , ErrUnknown ) == false { t.Fatalf( "%v" , err ) }
	if err := manager.Restore( north.IID ); err != nil { t.Fatal( err ) }
	acquire( t , manager , north.IID )
	if err := manager.SetOffline( north.IID , true ); err != nil { t.Fatal( err ) }
	if _ , _ , err := manager.Acquire( north.IID ); errors.Is( err , ErrOffline ) == false { t.Fatalf( "%v" , err ) }
	manager.SetOffline( north.IID , false )
	if _ , _ , err := manager.Acquire( "AAAAAAAAAAAA" ); errors.Is( err , ErrUnknown ) == false { t.Fatalf( "%v" , err ) }
}

func TestPurgeDeletesAnArchivedInstanceForGood( t *testing.T ) {
	cfg := testConfig( t )
	manager := openManager( t , cfg )
	north , _ := manager.Create( "North" )
	manager.Archive( north.IID )
	if purged , err := manager.PurgeArchived( time.Now() , time.Hour ); err != nil || len( purged ) != 0 { t.Fatalf( "%v %v" , purged , err ) }
	purged , err := manager.PurgeArchived( time.Now().Add( 2 * time.Hour ) , time.Hour )
	if err != nil || len( purged ) != 1 { t.Fatalf( "%v %v" , purged , err ) }
	if _ , stat_err := os.Stat( Dir( cfg.AppDir , north.IID ) ); os.IsNotExist( stat_err ) == false { t.Fatal( "files left" ) }
	if err = manager.Restore( north.IID ); errors.Is( err , ErrPurged ) == false { t.Fatalf( "%v" , err ) }
}

// The pool closes idle databases past max_open and never one in use.
func TestThePoolClosesOnlyIdleDatabases( t *testing.T ) {
	manager := openManager( t , testConfig( t ) )
	created := []Instance{}
	for _ , name := range []string{ "A" , "B" , "C" } {
		instance , _ := manager.Create( name )
		created = append( created , instance )
	}
	first , release_first , _ := manager.Acquire( created[ 0 ].IID )
	_ , release_second , _ := manager.Acquire( created[ 1 ].IID )
	release_second()
	_ , release_third , err := manager.Acquire( created[ 2 ].IID )
	if err != nil { t.Fatal( err ) }
	release_third()
	if _ , err = models.ListUsers( first ); err != nil { t.Fatalf( "a database in use was closed: %v" , err ) }
	release_first()
	release_first() // twice is harmless
}

// A pre-instance server: one app.db with an owner who has a password and
// two-factor, a user, and an API key handed out before.
func legacyServer( t *testing.T , cfg *config.Config ) ( owner *models.User , alice *models.User , key string ) {
	t.Helper()
	store , err := db.Open( cfg )
	if err != nil { t.Fatal( err ) }
	defer store.Close()
	owner , _ = models.CreateUser( store , "Claire" , models.RoleAdmin )
	alice , _ = models.CreateUser( store , "Alice" , models.RoleUser )
	if _ , err = models.EnsureOwner( store ); err != nil { t.Fatal( err ) }
	key , _ , err = models.IssueAPIKey( store , alice.ID , "script" , models.RoleUser , 0 )
	if err != nil { t.Fatal( err ) }
	if strings.Count( key , "." ) != 1 { t.Fatalf( "legacy keys are two-part: %s" , key ) }
	os.MkdirAll( filepath.Join( cfg.AppDir , config.StorageDirName , config.FilesDirName ) , 0o700 )
	os.WriteFile( filepath.Join( cfg.AppDir , config.StorageDirName , config.FilesDirName , "f1" ) , []byte( "bytes" ) , 0o600 )
	return
}

func TestMovingAnOldServerKeepsEveryoneWorking( t *testing.T ) {
	cfg := testConfig( t )
	owner , alice , key := legacyServer( t , cfg )
	manager := openManager( t , cfg )

	active := manager.Active()
	if len( active ) != 1 || active[ 0 ].Name != legacyName { t.Fatalf( "%+v" , active ) }
	iid := active[ 0 ].IID
	if legacy_iid , on := manager.Legacy(); legacy_iid != iid || on == false { t.Fatal( "legacy credentials should be on for the moved instance" ) }

	store := acquire( t , manager , iid )
	if found , user := models.LoadAPIKey( store , key ); found == nil || user == nil || user.ID != alice.ID { t.Fatal( "the old key stopped working" ) }
	seat , err := models.GetUser( store , owner.ID )
	if err != nil || seat.IsSeat() == false { t.Fatalf( "%+v %v" , seat , err ) }

	control_owner_id , _ := models.OwnerID( manager.Control() )
	control_owner , err := models.GetUser( manager.Control() , control_owner_id )
	if err != nil || control_owner.DisplayName != "Claire" || control_owner.IsSeat() { t.Fatalf( "%+v %v" , control_owner , err ) }

	if _ , err = os.Stat( filepath.Join( Dir( cfg.AppDir , iid ) , config.StorageDirName , config.FilesDirName , "f1" ) ); err != nil { t.Fatal( "files did not move" ) }
	if _ , err = os.Stat( cfg.DatabasePath ); os.IsNotExist( err ) == false { t.Fatal( "app.db should be renamed" ) }
	kept , _ := filepath.Glob( cfg.DatabasePath + ".before-instances-*" )
	if len( kept ) != 1 { t.Fatal( "the old database was not kept" ) }

	// Turning legacy credentials off is for good.
	if err = manager.EndLegacy(); err != nil { t.Fatal( err ) }
	if found , _ := models.LoadAPIKey( store , key ); found != nil { t.Fatal( "the old key works after legacy credentials ended" ) }
}

// A second instance never takes credentials from before instances.
func TestOldCredentialsNeverReachANewInstance( t *testing.T ) {
	cfg := testConfig( t )
	_ , _ , key := legacyServer( t , cfg )
	manager := openManager( t , cfg )
	other , _ := manager.Create( "Other" )
	store := acquire( t , manager , other.IID )
	if found , _ := models.LoadAPIKey( store , key ); found != nil { t.Fatal( "a legacy key resolved in a new instance" ) }
}

// A server that never ran a version with today's sealing moves in one start
// (spec INST-40), and app.db is kept exactly as it was.
func TestAnOldSealedServerMovesInOneStart( t *testing.T ) {
	cfg := testConfig( t )
	_ , alice , key := legacyServer( t , cfg )
	sealTheOldWay( t , cfg )
	before , err := os.ReadFile( cfg.DatabasePath )
	if err != nil { t.Fatal( err ) }

	manager := openManager( t , cfg )
	store := acquire( t , manager , manager.Active()[ 0 ].IID )
	if found , user := models.LoadAPIKey( store , key ); found == nil || user == nil || user.ID != alice.ID { t.Fatal( "the old key stopped working" ) }
	kept , _ := filepath.Glob( cfg.DatabasePath + ".before-instances-*" )
	if len( kept ) != 1 { t.Fatalf( "%d copies of the old database, want 1" , len( kept ) ) }
	if after , _ := os.ReadFile( kept[ 0 ] ); bytes.Equal( before , after ) == false { t.Fatal( "the old database was changed by the move" ) }
}

func TestADryRunLeavesAnOldSealedDatabaseAlone( t *testing.T ) {
	cfg := testConfig( t )
	legacyServer( t , cfg )
	sealTheOldWay( t , cfg )
	before , _ := os.ReadFile( cfg.DatabasePath )
	listed , _ := os.ReadDir( cfg.AppDir )
	if err := MoveLegacy( cfg , true ); err != nil { t.Fatal( err ) }
	if after , _ := os.ReadFile( cfg.DatabasePath ); bytes.Equal( before , after ) == false { t.Fatal( "the dry run changed app.db" ) }
	if left , _ := os.ReadDir( cfg.AppDir ); len( left ) != len( listed ) { t.Fatalf( "the dry run left files behind: %v" , left ) }
}

// sealTheOldWay rewrites app.db as a version before sealing 2 left it: every
// record under secret.key itself, bound to nothing.
func sealTheOldWay( t *testing.T , cfg *config.Config ) {
	t.Helper()
	handle , err := bolt.Open( cfg.DatabasePath , 0o600 , nil )
	if err != nil { t.Fatal( err ) }
	defer handle.Close()
	record_key := encryption.SubKey( cfg.SecretKey , encryption.PurposeDB )
	err = handle.Update( func( tx *bolt.Tx ) ( tx_err error ) {
		tx_err = tx.ForEach( func( name []byte , bucket *bolt.Bucket ) ( bucket_err error ) {
			if string( name ) == db.BucketSchema { return }
			changed := map[ string ][]byte{}
			bucket_err = bucket.ForEach( func( key []byte , value []byte ) ( record_err error ) {
				bound := append( append( append( []byte{} , name... ) , 0 ) , key... )
				plain , record_err := encryption.ChaChaDecryptBound( record_key , value , bound )
				if record_err != nil { return }
				changed[ string( key ) ] , record_err = encryption.ChaChaEncryptBytes( cfg.SecretKey , plain )
				return
			} )
			for key , value := range changed {
				if bucket_err == nil { bucket_err = bucket.Put( []byte( key ) , value ) }
			}
			return
		} )
		if tx_err == nil { tx_err = tx.Bucket( []byte( db.BucketSchema ) ).Delete( []byte( "sealing" ) ) }
		return
	} )
	if err != nil { t.Fatal( err ) }
}

func TestAMoveCutShortResumesIntoTheSameInstance( t *testing.T ) {
	cfg := testConfig( t )
	legacyServer( t , cfg )
	iid := NewIID()
	os.WriteFile( filepath.Join( cfg.AppDir , journalName ) , []byte( iid ) , 0o600 )
	// A half-written copy from the cut.
	os.MkdirAll( Dir( cfg.AppDir , iid ) , 0o700 )
	os.WriteFile( DatabasePath( cfg.AppDir , iid ) + ".partial" , []byte( "junk" ) , 0o600 )
	manager := openManager( t , cfg )
	active := manager.Active()
	if len( active ) != 1 || active[ 0 ].IID != iid { t.Fatalf( "%+v" , active ) }
	if _ , err := os.Stat( filepath.Join( cfg.AppDir , journalName ) ); os.IsNotExist( err ) == false { t.Fatal( "journal left behind" ) }
}

func TestADryRunChangesNothing( t *testing.T ) {
	cfg := testConfig( t )
	legacyServer( t , cfg )
	if err := MoveLegacy( cfg , true ); err != nil { t.Fatal( err ) }
	if _ , err := os.Stat( ControlPath( cfg.AppDir ) ); os.IsNotExist( err ) == false { t.Fatal( "a dry run made control.db" ) }
	if _ , err := os.Stat( cfg.DatabasePath ); err != nil { t.Fatal( "a dry run moved app.db" ) }
}

// Legacy use is counted per credential per day, over the last 30 days, kept
// across a restart, and forgotten when legacy credentials end (spec INST-16).
func TestLegacyUseIsCountedOncePerCredential( t *testing.T ) {
	cfg := testConfig( t )
	legacyServer( t , cfg )
	now := time.Date( 2026 , 12 , 10 , 12 , 0 , 0 , 0 , time.UTC )
	legacyClock = func() time.Time { return now }
	t.Cleanup( func() { legacyClock = time.Now } )

	manager , err := Open( cfg )
	if err != nil { t.Fatal( err ) }
	manager.NoteLegacyUse( "key" , "k1" )
	manager.NoteLegacyUse( "key" , "k1" )
	manager.NoteLegacyUse( "session" , "k1" )
	if used := manager.LegacyUsed(); used != 2 { t.Fatalf( "one key twice and one session: %d" , used ) }
	manager.Close()

	now = now.AddDate( 0 , 0 , LegacyWindowDays - 1 )
	manager = openManager( t , cfg )
	if used := manager.LegacyUsed(); used != 2 { t.Fatalf( "the count did not survive a restart: %d" , used ) }
	manager.NoteLegacyUse( "link" , "l1" )
	now = now.AddDate( 0 , 0 , 2 )
	if used := manager.LegacyUsed(); used != 1 { t.Fatalf( "uses past 30 days still count: %d" , used ) }

	if err = manager.EndLegacy(); err != nil { t.Fatal( err ) }
	manager.NoteLegacyUse( "key" , "k2" )
	if used := manager.LegacyUsed(); used != 0 { t.Fatalf( "counting after the end: %d" , used ) }
}

// A server that never had legacy credentials counts nothing.
func TestNoLegacyUseWithoutLegacyCredentials( t *testing.T ) {
	manager := openManager( t , testConfig( t ) )
	manager.NoteLegacyUse( "key" , "k1" )
	if used := manager.LegacyUsed(); used != 0 { t.Fatalf( "%d" , used ) }
}
