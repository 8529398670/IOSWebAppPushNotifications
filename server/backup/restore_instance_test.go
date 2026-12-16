package backup

import (
	tar "archive/tar"
	errors "errors"
	os "os"
	filepath "path/filepath"
	strings "strings"
	testing "testing"
	time "time"

	config "ipb/server/config"
	instances "ipb/server/instances"
	models "ipb/server/models"
)

// What these pin down (spec INST-38): one instance comes back from its
// export while the others keep serving, a busy instance is left as it was,
// and a file that is not this instance's export changes nothing.

func exportTo( t *testing.T , manager *instances.Manager , cfg *config.Config , iid string , include_key bool ) ( path string ) {
	t.Helper()
	path = filepath.Join( t.TempDir() , "instance-" + iid + ".tar.gz" )
	output , err := os.Create( path )
	if err != nil { t.Fatal( err ) }
	defer output.Close()
	if _ , err = ExportInstance( manager , cfg , iid , include_key , cfg.AppDir , output ); err != nil { t.Fatal( err ) }
	return
}

func liveNames( t *testing.T , manager *instances.Manager , iid string ) ( names []string ) {
	t.Helper()
	store , release , err := manager.Acquire( iid )
	if err != nil { t.Fatal( err ) }
	defer release()
	users , err := models.ListUsers( store )
	if err != nil { t.Fatal( err ) }
	for _ , user := range users { names = append( names , user.DisplayName ) }
	return
}

func TestAnInstanceComesBackWhileTheOthersKeepServing( t *testing.T ) {
	cfg := testConfig( t )
	manager := openManager( t , cfg )
	north , north_store , north_release := newInstance( t , manager , "North" )
	south , south_store , _ := newInstance( t , manager , "South" )
	if _ , err := models.CreateUser( north_store , "Before" , models.RoleUser ); err != nil { t.Fatal( err ) }
	exported := exportTo( t , manager , cfg , north , false )
	if _ , err := models.CreateUser( north_store , "After" , models.RoleUser ); err != nil { t.Fatal( err ) }
	photo := filepath.Join( north_store.StorageDir() , "photos" , "a.txt" )
	os.WriteFile( photo , []byte( "changed" ) , 0o600 )
	north_release()

	// South stays borrowed throughout, as a request in flight would hold it.
	if _ , err := models.CreateUser( south_store , "Southerner" , models.RoleUser ); err != nil { t.Fatal( err ) }

	result , err := RestoreInstance( manager , cfg , InstanceRestoreOptions{ From: exported , IID: north } )
	if err != nil { t.Fatal( err ) }
	if result.Rekeyed { t.Fatal( "same key, but it was rekeyed" ) }

	names := liveNames( t , manager , north )
	if contains( names , "Before" ) == false || contains( names , "After" ) { t.Fatalf( "restored users: %v" , names ) }
	body , err := os.ReadFile( photo )
	if err != nil || string( body ) != "original" { t.Fatalf( "restored storage: %q %v" , body , err ) }
	kept , err := os.ReadFile( filepath.Join( result.Saved , "storage" , "photos" , "a.txt" ) )
	if err != nil || string( kept ) != "changed" { t.Fatalf( "kept storage: %q %v" , kept , err ) }
	if _ , err := os.Stat( filepath.Join( result.Saved , "app.db" ) ); err != nil { t.Fatal( err ) }
	if instances.ValidIID( filepath.Base( result.Saved ) ) { t.Fatal( "the folder set aside is shaped like an instance" ) }

	if instance , _ := manager.Get( north ); instance.Status != instances.StatusActive { t.Fatalf( "north after: %s" , instance.Status ) }
	if users , err := models.ListUsers( south_store ); err != nil || len( users ) != 2 { t.Fatalf( "south while north was restored: %d %v" , len( users ) , err ) }
	if names := liveNames( t , manager , south ); contains( names , "Southerner" ) == false { t.Fatalf( "south after: %v" , names ) }
}

func TestARestoreGivesUpOnABusyInstanceAndLeavesItAsItWas( t *testing.T ) {
	previous := offlineWait
	offlineWait = 100 * time.Millisecond
	t.Cleanup( func() { offlineWait = previous } )

	cfg := testConfig( t )
	manager := openManager( t , cfg )
	north , store , _ := newInstance( t , manager , "North" )
	exported := exportTo( t , manager , cfg , north , false )
	if _ , err := models.CreateUser( store , "Kept" , models.RoleUser ); err != nil { t.Fatal( err ) }

	// store is still borrowed, as a long request would hold it.
	if _ , err := RestoreInstance( manager , cfg , InstanceRestoreOptions{ From: exported } ); errors.Is( err , instances.ErrBusy ) == false {
		t.Fatalf( "restore under a borrowed database: %v" , err )
	}
	if instance , _ := manager.Get( north ); instance.Status != instances.StatusActive { t.Fatalf( "left %s" , instance.Status ) }
	if names := liveNames( t , manager , north ); contains( names , "Kept" ) == false { t.Fatalf( "users: %v" , names ) }
}

func TestAnInstanceBeingRestoredOpensForNobody( t *testing.T ) {
	cfg := testConfig( t )
	manager := openManager( t , cfg )
	north , _ , release := newInstance( t , manager , "North" )
	release()
	back , err := manager.TakeOffline( north , time.Second )
	if err != nil { t.Fatal( err ) }
	if _ , _ , err := manager.Acquire( north ); errors.Is( err , instances.ErrOffline ) == false { t.Fatalf( "acquire while offline: %v" , err ) }
	if _ , err := manager.TakeOffline( north , time.Second ); errors.Is( err , instances.ErrOffline ) == false { t.Fatalf( "a second restore at once: %v" , err ) }
	if err := back(); err != nil { t.Fatal( err ) }
	if _ , release , err := manager.Acquire( north ); err != nil { t.Fatal( err ) } else { release() }
}

func TestARestoreRefusesAFileThatIsNotThisInstancesExport( t *testing.T ) {
	cfg := testConfig( t )
	manager := openManager( t , cfg )
	north , _ , north_release := newInstance( t , manager , "North" )
	south , _ , south_release := newInstance( t , manager , "South" )
	north_release()
	south_release()
	exported := exportTo( t , manager , cfg , north , false )

	if _ , err := RestoreInstance( manager , cfg , InstanceRestoreOptions{ From: exported , IID: south } ); err == nil || strings.Contains( err.Error() , "holds instance" ) == false {
		t.Fatalf( "another instance's export: %v" , err )
	}
	whole , err := Create( manager , cfg , Options{} )
	if err != nil { t.Fatal( err ) }
	if _ , err := RestoreInstance( manager , cfg , InstanceRestoreOptions{ From: whole.Path } ); err == nil {
		t.Fatal( "a whole backup was taken for one instance" )
	}
	escaping := filepath.Join( t.TempDir() , "escaping.tar.gz" )
	writeTar( t , escaping , []tar.Header{ { Name: "storage/../../x" , Typeflag: tar.TypeReg , Mode: 0o600 , Size: 1 } } )
	if _ , err := RestoreInstance( manager , cfg , InstanceRestoreOptions{ From: escaping } ); err == nil || strings.Contains( err.Error() , "never contains" ) == false {
		t.Fatalf( "an entry outside the export: %v" , err )
	}
	if err := manager.Archive( north ); err != nil { t.Fatal( err ) }
	if _ , err := RestoreInstance( manager , cfg , InstanceRestoreOptions{ From: exported } ); err == nil || strings.Contains( err.Error() , "archived" ) == false {
		t.Fatalf( "into an archived instance: %v" , err )
	}

	entries , _ := os.ReadDir( filepath.Join( cfg.AppDir , instances.DirName ) )
	for _ , entry := range entries {
		if strings.Contains( entry.Name() , "before-restore" ) { t.Fatalf( "a refused restore left %s behind" , entry.Name() ) }
	}
	leftovers , _ := os.ReadDir( cfg.AppDir )
	for _ , entry := range leftovers {
		if strings.HasPrefix( entry.Name() , ".restore-instance-" ) { t.Fatalf( "staging %s left behind" , entry.Name() ) }
	}
}
