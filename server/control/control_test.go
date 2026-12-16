package control

import (
	json "encoding/json"
	http "net/http"
	httptest "net/http/httptest"
	os "os"
	filepath "path/filepath"
	strings "strings"
	testing "testing"

	config "ipb/server/config"
	encryption "ipb/server/encryption"
	instances "ipb/server/instances"
	models "ipb/server/models"
)

func TestMain( m *testing.M ) {
	encryption.UseCheapBcryptForTests()
	os.Exit( m.Run() )
}

func testServer( t *testing.T , instance_names ...string ) ( server *Server , iids []string ) {
	t.Helper()
	dir := t.TempDir()
	cfg := &config.Config{
		AppDir:        dir,
		DatabasePath:  filepath.Join( dir , config.DatabaseFileName ),
		SecretKey:     strings.Repeat( "ab" , 32 ),
		EncryptAtRest: true,
		Instances:     config.InstancesConfig{ MaxOpen: 2 },
	}
	manager , err := instances.Open( cfg )
	if err != nil { t.Fatal( err ) }
	t.Cleanup( func() { manager.Close() } )
	if _ , err = models.CreateUser( manager.Control() , "Owner" , models.RoleAdmin ); err != nil { t.Fatal( err ) }
	if _ , err = models.EnsureOwner( manager.Control() ); err != nil { t.Fatal( err ) }
	for _ , name := range instance_names {
		instance , create_err := manager.Create( name )
		if create_err != nil { t.Fatal( create_err ) }
		iids = append( iids , instance.IID )
	}
	server = &Server{ instances: manager , settings: config.NewStaticHolder( cfg ) }
	return
}

func scopedGet( t *testing.T , server *Server , scope string ) ( recorder *httptest.ResponseRecorder ) {
	t.Helper()
	request := httptest.NewRequest( http.MethodGet , "/v1/users" , nil )
	if scope != "" { request.Header.Set( ScopeHeader , scope ) }
	recorder = httptest.NewRecorder()
	server.routes().ServeHTTP( recorder , request )
	return
}

func TestNoScopeWithTwoInstancesIsRefused( t *testing.T ) {
	server , _ := testServer( t , "North" , "South" )
	recorder := scopedGet( t , server , "" )
	if recorder.Code != http.StatusBadRequest { t.Fatalf( "status %d: %s" , recorder.Code , recorder.Body.String() ) }
	if strings.Contains( recorder.Body.String() , "--instance" ) == false { t.Fatalf( "body %s" , recorder.Body.String() ) }
}

func TestNoScopeWithOneInstanceUsesIt( t *testing.T ) {
	server , _ := testServer( t , "North" )
	if recorder := scopedGet( t , server , "" ); recorder.Code != http.StatusOK { t.Fatalf( "status %d: %s" , recorder.Code , recorder.Body.String() ) }
}

func TestControlScopeReachesTheOwner( t *testing.T ) {
	server , iids := testServer( t , "North" , "South" )
	recorder := scopedGet( t , server , instances.ControlScope )
	if recorder.Code != http.StatusOK { t.Fatalf( "status %d: %s" , recorder.Code , recorder.Body.String() ) }
	users := []UserResponse{}
	if err := json.Unmarshal( recorder.Body.Bytes() , &users ) ; err != nil { t.Fatal( err ) }
	owners := 0
	for _ , user := range users {
		if user.Owner { owners++ }
	}
	if owners != 1 { t.Fatalf( "control scope shows %d owners: %+v" , owners , users ) }

	// An instance's own scope is a different set of accounts.
	if len( users ) != 1 { t.Fatalf( "control holds %d accounts, want the owner alone" , len( users ) ) }
	recorder = scopedGet( t , server , iids[ 0 ] )
	if recorder.Code != http.StatusOK { t.Fatalf( "status %d" , recorder.Code ) }
	instance_users := []UserResponse{}
	if err := json.Unmarshal( recorder.Body.Bytes() , &instance_users ) ; err != nil { t.Fatal( err ) }
	if len( instance_users ) != 1 {
		t.Fatalf( "instance accounts: %+v" , instance_users )
	}
}

func TestUnknownAndBadScopes( t *testing.T ) {
	server , _ := testServer( t , "North" )
	if recorder := scopedGet( t , server , "AAAAAAAAAAAA" ); recorder.Code != http.StatusNotFound { t.Fatalf( "unknown: %d" , recorder.Code ) }
	if recorder := scopedGet( t , server , "no way" ); recorder.Code != http.StatusBadRequest { t.Fatalf( "bad: %d" , recorder.Code ) }
}

// The socket has no credential, so this directory is all that guards it in
// the container. Every case here is something that could be waiting in /tmp.
func TestPrivateDir( t *testing.T ) {
	t.Run( "made when missing" , func( t *testing.T ) {
		dir := filepath.Join( t.TempDir() , "control" )
		if err := privateDir( dir ); err != nil { t.Fatal( err ) }
		info , err := os.Lstat( dir )
		if err != nil { t.Fatal( err ) }
		if info.Mode().Perm() != 0o700 { t.Fatalf( "mode %v, want 0700" , info.Mode().Perm() ) }
	} )

	t.Run( "accepted when already private" , func( t *testing.T ) {
		dir := filepath.Join( t.TempDir() , "control" )
		if err := os.Mkdir( dir , 0o700 ); err != nil { t.Fatal( err ) }
		if err := privateDir( dir ); err != nil { t.Fatal( err ) }
	} )

	t.Run( "refused when others can enter" , func( t *testing.T ) {
		dir := filepath.Join( t.TempDir() , "control" )
		if err := os.Mkdir( dir , 0o700 ); err != nil { t.Fatal( err ) }
		if err := os.Chmod( dir , 0o755 ); err != nil { t.Fatal( err ) }
		err := privateDir( dir )
		if err == nil || strings.Contains( err.Error() , "not private" ) == false {
			t.Fatalf( "got %v" , err )
		}
	} )

	t.Run( "refused when a symlink" , func( t *testing.T ) {
		base := t.TempDir()
		target := filepath.Join( base , "target" )
		if err := os.Mkdir( target , 0o700 ); err != nil { t.Fatal( err ) }
		dir := filepath.Join( base , "control" )
		if err := os.Symlink( target , dir ); err != nil { t.Fatal( err ) }
		err := privateDir( dir )
		if err == nil || strings.Contains( err.Error() , "not private" ) == false {
			t.Fatalf( "got %v" , err )
		}
	} )

	t.Run( "refused when a file" , func( t *testing.T ) {
		dir := filepath.Join( t.TempDir() , "control" )
		if err := os.WriteFile( dir , nil , 0o600 ); err != nil { t.Fatal( err ) }
		err := privateDir( dir )
		if err == nil || strings.Contains( err.Error() , "not private" ) == false {
			t.Fatalf( "got %v" , err )
		}
	} )
}
