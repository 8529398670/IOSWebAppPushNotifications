package routes

import (
	tar "archive/tar"
	bytes "bytes"
	gzip "compress/gzip"
	json "encoding/json"
	fmt "fmt"
	io "io"
	http "net/http"
	strings "strings"
	testing "testing"
	time "time"

	fiber "github.com/gofiber/fiber/v3"

	config "ipb/server/config"
	db "ipb/server/db"
	instances "ipb/server/instances"
	logs "ipb/server/logs"
	models "ipb/server/models"
	stream "ipb/server/stream"
)

// instanceAdmin makes an account of store an instance admin, as the owner
// would.
func instanceAdmin( t *testing.T , store *db.Store , name string ) ( user *models.User ) {
	t.Helper()
	user , err := models.CreateUser( store , name , models.RoleAdmin )
	if err != nil { t.Fatal( err ) }
	if _ , err = models.SetUserRole( store , user.ID , 0 , models.RoleInstanceAdmin ); err != nil { t.Fatal( err ) }
	user.Role = models.RoleInstanceAdmin
	return
}

// signInTo signs a browser in to an account of any instance, through a
// login link, as the fixture's signIn does for the first one.
func signInTo( t *testing.T , fixture *authFixture , store *db.Store , user_id uint64 ) ( client *browser ) {
	t.Helper()
	credential , _ , err := models.IssueLoginLink( store , user_id , models.OnceLink( time.Hour ) )
	if err != nil { t.Fatal( err ) }
	client = fixture.browser()
	if status , reply := client.post( t , "/api/login" , fiber.Map{ "credential": credential } ); status != fiber.StatusOK { t.Fatalf( "%d %v" , status , reply ) }
	return
}

// Only the owner makes or unmakes an instance admin, from inside the
// instance as its seat or from the Instances screen (spec INST-26, INST-27).
func TestOnlyTheOwnerMakesInstanceAdmins( t *testing.T ) {
	fixture := newAuthFixture( t )
	bob , _ := models.CreateUser( fixture.store , "Bob" , models.RoleAdmin )
	carl , _ := models.CreateUser( fixture.store , "Carl" , models.RoleAdmin )
	pia := instanceAdmin( t , fixture.store , "Pia" )
	role := func( client *browser , user *models.User , to string ) ( status int , reply map[ string ]any ) {
		status , reply = send( t , client , userPath( user , "role" ) , fiber.Map{ "role": to } )
		return
	}

	if status , reply := role( fixture.signIn( t , bob.ID ) , fixture.alice , models.RoleInstanceAdmin ); status != fiber.StatusForbidden || reply[ "code" ] != "owner_required" { t.Fatalf( "an admin made an instance admin: %d %v" , status , reply ) }
	pia_client := fixture.signIn( t , pia.ID )
	if status , reply := role( pia_client , fixture.alice , models.RoleInstanceAdmin ); status != fiber.StatusForbidden || reply[ "code" ] != "owner_required" { t.Fatalf( "an instance admin made another: %d %v" , status , reply ) }
	if status , _ := role( fixture.signIn( t , fixture.owner.ID ) , bob , models.RoleInstanceAdmin ); status != fiber.StatusOK { t.Fatalf( "the seat could not: %d" , status ) }
	if status , reply := role( pia_client , bob , models.RoleUser ); status != fiber.StatusForbidden || reply[ "code" ] != "owner_required" { t.Fatalf( "an instance admin demoted another: %d %v" , status , reply ) }
	if status , reply := role( pia_client , carl , models.RoleUser ); status != fiber.StatusOK { t.Fatalf( "an instance admin could not demote an admin: %d %v" , status , reply ) }

	// From control, acting as the instance's seat.
	claire , _ := controlOwner( t , fixture )
	iid := fixture.store.Scope()
	path := "/api/owner/instances/" + iid + "/admins"
	if status , reply := send( t , claire , path , fiber.Map{ "user_id": carl.ID , "on": true } ); status != fiber.StatusOK { t.Fatalf( "%d %v" , status , reply ) }
	if found , _ := models.GetUser( fixture.store , carl.ID ); found.Role != models.RoleInstanceAdmin { t.Fatalf( "carl is %s" , found.Role ) }
	if status , reply := send( t , claire , path , fiber.Map{ "user_id": carl.ID , "on": false } ); status != fiber.StatusOK { t.Fatalf( "%d %v" , status , reply ) }
	if found , _ := models.GetUser( fixture.store , carl.ID ); found.Role != models.RoleAdmin { t.Fatalf( "carl is %s" , found.Role ) }
	if status , _ := send( t , claire , path , fiber.Map{ "user_id": fixture.owner.ID , "on": true } ); status != fiber.StatusConflict { t.Fatalf( "the seat: %d" , status ) }
	if status , _ := send( t , claire , path , fiber.Map{ "user_id": 999 , "on": true } ); status != fiber.StatusNotFound { t.Fatalf( "no account: %d" , status ) }

	// The accounts list leaves the seat out.
	status , reply := claire.do( t , http.MethodGet , "/api/owner/instances/" + iid + "/accounts" , nil )
	if status != fiber.StatusOK { t.Fatalf( "%d %v" , status , reply ) }
	for _ , row := range reply[ "users" ].( []any ) {
		if row.( map[ string ]any )[ "kind" ] == models.KindOwner { t.Fatal( "the seat is listed" ) }
	}
	// And none of this is anyone else's.
	if status , _ := send( t , fixture.signIn( t , fixture.owner.ID ) , path , fiber.Map{ "user_id": carl.ID , "on": true } ); status != fiber.StatusNotFound { t.Fatalf( "the seat used the Instances screen: %d" , status ) }
}

// An instance admin switches passwords on and off for admins and below, and
// nobody else in the instance does (spec INST-29).
func TestAnInstanceAdminSetsPasswordAccess( t *testing.T ) {
	fixture := newAuthFixture( t )
	pia := instanceAdmin( t , fixture.store , "Pia" )
	quinn := instanceAdmin( t , fixture.store , "Quinn" )
	bob , _ := models.CreateUser( fixture.store , "Bob" , models.RoleAdmin )
	access := func( client *browser , user *models.User ) ( status int ) {
		status , _ = send( t , client , fmt.Sprintf( "/api/owner/users/%d/password-access" , user.ID ) , fiber.Map{ "allowed": false } )
		return
	}
	pia_client := fixture.signIn( t , pia.ID )
	if status := access( pia_client , bob ); status != fiber.StatusOK { t.Fatalf( "an admin: %d" , status ) }
	if status := access( pia_client , quinn ); status != fiber.StatusForbidden { t.Fatalf( "another instance admin: %d" , status ) }
	if status := access( fixture.signIn( t , bob.ID ) , fixture.alice ); status != fiber.StatusNotFound { t.Fatalf( "an admin used it: %d" , status ) }
	if status := access( fixture.signIn( t , fixture.owner.ID ) , quinn ); status != fiber.StatusOK { t.Fatalf( "the seat: %d" , status ) }
}

// An instance admin lets their own key make keys; a service account's keys
// stay the owner's to switch (spec INST-29).
func TestAnInstanceAdminLetsTheirOwnKeyMintKeys( t *testing.T ) {
	fixture := newAuthFixture( t )
	pia := instanceAdmin( t , fixture.store , "Pia" )
	bob , _ := models.CreateUser( fixture.store , "Bob" , models.RoleAdmin )
	_ , pia_key , err := models.IssueAPIKey( fixture.store , pia.ID , "hub" , models.RoleAdmin , time.Hour )
	if err != nil { t.Fatal( err ) }
	_ , bob_key , err := models.IssueAPIKey( fixture.store , bob.ID , "hub" , models.RoleAdmin , time.Hour )
	if err != nil { t.Fatal( err ) }
	if status , reply := send( t , fixture.signIn( t , pia.ID ) , "/api/keys/" + pia_key.ID + "/mint-keys" , fiber.Map{ "may_mint_keys": true } ); status != fiber.StatusOK { t.Fatalf( "%d %v" , status , reply ) }
	if status , _ := send( t , fixture.signIn( t , bob.ID ) , "/api/keys/" + bob_key.ID + "/mint-keys" , fiber.Map{ "may_mint_keys": true } ); status != fiber.StatusForbidden { t.Fatalf( "an admin: %d" , status ) }
}

// The disk is the owner's to see, from control; an instance sees only its
// own bytes against its own limit (spec INST-30).
func TestTheDiskIsTheOwnersAlone( t *testing.T ) {
	fixture := newAuthFixture( t )
	fixture.cfg.Files.Enabled = true
	secondInstance( t , fixture )
	seat := fixture.signIn( t , fixture.owner.ID )
	status , reply := seat.do( t , http.MethodGet , "/api/admin/storage" , nil )
	if status != fiber.StatusOK { t.Fatalf( "%d %v" , status , reply ) }
	if _ , has := reply[ "disk_free_bytes" ]; has { t.Fatalf( "an instance sees the disk: %v" , reply ) }
	if status , _ = seat.do( t , http.MethodGet , "/api/owner/storage" , nil ); status != fiber.StatusNotFound { t.Fatalf( "the seat saw the disk: %d" , status ) }
	claire , _ := controlOwner( t , fixture )
	status , reply = claire.do( t , http.MethodGet , "/api/owner/storage" , nil )
	if status != fiber.StatusOK || len( reply[ "instances" ].( []any ) ) != 2 { t.Fatalf( "%d %v" , status , reply ) }
}

// Each instance has its own log. Its instance admins read it, and nothing in
// it is another instance's; deleting from it stays the owner's (INST-29).
func TestAnInstanceAdminReadsOnlyTheirOwnLog( t *testing.T ) {
	fixture := newAuthFixture( t )
	_ , other_store , canary := secondInstance( t , fixture )
	logger := logs.New( config.LogsConfig{ Enabled: true , Dir: t.TempDir() , RetentionDays: 7 , MaxTotalBytes: 1 << 20 , MaxFileBytes: 1 << 20 } , fixture.cfg.SecretKey , true )
	logger.Scoped( fixture.handlers.Instances.LogScopes() )
	logger.Start()
	t.Cleanup( logger.Close )
	fixture.handlers.Logs = logger
	fixture.handlers.LogStreams = stream.NewHubs( 2 )

	pia := fixture.signIn( t , instanceAdmin( t , fixture.store , "Pia" ).ID )
	ola := signInTo( t , fixture , other_store , instanceAdmin( t , other_store , "Ola" ).ID )
	if status , reply := send( t , pia , "/api/admin/users" , fiber.Map{ "display_name": "Zed" , "role": "user" } ); status != fiber.StatusCreated { t.Fatalf( "%d %v" , status , reply ) }
	if status , reply := send( t , ola , "/api/admin/users" , fiber.Map{ "display_name": canary + "-made" , "role": "user" } ); status != fiber.StatusCreated { t.Fatalf( "%d %v" , status , reply ) }

	// read is every entry of today's log, as client may see it, once one
	// says want: the writer puts them down on its own goroutine.
	today := time.Now().UTC().Format( logs.DayLayout )
	read := func( client *browser , want string ) ( text string ) {
		t.Helper()
		for range 50 {
			status , reply := client.do( t , http.MethodGet , "/api/owner/logs/days/" + today , nil )
			if status != fiber.StatusOK { t.Fatalf( "%d %v" , status , reply ) }
			if text = mustJSON( t , reply ); strings.Contains( text , want ) { return }
			time.Sleep( 100 * time.Millisecond )
		}
		t.Fatalf( "%q never reached the log: %s" , want , text )
		return
	}
	ours := read( pia , "Zed" )
	if strings.Contains( ours , canary ) || strings.Contains( ours , "Ola" ) { t.Fatalf( "an instance's log holds another's: %s" , ours ) }
	theirs := read( ola , canary + "-made" )
	if strings.Contains( theirs , "Zed" ) || strings.Contains( theirs , "Pia" ) { t.Fatalf( "an instance's log holds another's: %s" , theirs ) }

	// The settings are config.yaml's, the owner's.
	if _ , days := pia.do( t , http.MethodGet , "/api/owner/logs/days" , nil ); days[ "settings" ] != nil { t.Fatalf( "an instance admin sees the settings: %v" , days ) }
	if _ , days := fixture.signIn( t , fixture.owner.ID ).do( t , http.MethodGet , "/api/owner/logs/days" , nil ); days[ "settings" ] == nil { t.Fatalf( "the owner lost the settings: %v" , days ) }
	// Deleting stays the owner's; anyone below an instance admin sees no log.
	if status , _ := send( t , pia , "/api/owner/logs/prune" , fiber.Map{} ); status != fiber.StatusNotFound { t.Fatalf( "an instance admin pruned: %d" , status ) }
	bob , _ := models.CreateUser( fixture.store , "Bob" , models.RoleAdmin )
	for _ , client := range []*browser{ fixture.signIn( t , bob.ID ) , fixture.signIn( t , fixture.alice.ID ) } {
		if status , _ := client.do( t , http.MethodGet , "/api/owner/logs/days" , nil ); status != fiber.StatusNotFound { t.Fatalf( "%d" , status ) }
	}
	// The control log has neither instance's people in it.
	claire , _ := controlOwner( t , fixture )
	if _ , control := claire.do( t , http.MethodGet , "/api/owner/logs/days/" + today , nil ); strings.Contains( mustJSON( t , control ) , "Zed" ) || strings.Contains( mustJSON( t , control ) , canary ) {
		t.Fatalf( "the control log holds an instance's entries: %v" , control )
	}
}

// exported posts an export request and reads the archive's members by name.
func exported( t *testing.T , client *browser , iid string , include_key bool ) ( status int , members map[ string ][]byte ) {
	t.Helper()
	body , _ := json.Marshal( fiber.Map{ "include_key": include_key , "csrf_token": client.csrf( t ) } )
	request , _ := http.NewRequest( http.MethodPost , "/api/owner/instances/" + iid + "/export" , bytes.NewReader( body ) )
	request.Header.Set( "Content-Type" , "application/json" )
	request.Header.Set( "Cookie" , client.cookie )
	response , err := client.fixture.app.Test( request , fiber.TestConfig{ Timeout: 10 * time.Second } )
	if err != nil { t.Fatal( err ) }
	status = response.StatusCode
	if status != fiber.StatusOK { return }
	unzipped , err := gzip.NewReader( response.Body )
	if err != nil { t.Fatal( err ) }
	members = map[ string ][]byte{}
	archive := tar.NewReader( unzipped )
	for {
		header , next_err := archive.Next()
		if next_err == io.EOF { break }
		if next_err != nil { t.Fatal( next_err ) }
		members[ header.Name ] , _ = io.ReadAll( archive )
	}
	return
}

// One instance downloads on its own: its database and row, never
// secret.key, and its own key only when asked for (spec INST-37).
func TestTheOwnerExportsOneInstance( t *testing.T ) {
	fixture := newAuthFixture( t )
	secondInstance( t , fixture )
	claire , _ := controlOwner( t , fixture )
	iid := fixture.store.Scope()
	status , members := exported( t , claire , iid , false )
	if status != fiber.StatusOK { t.Fatalf( "%d" , status ) }
	manifest := map[ string ]any{}
	json.Unmarshal( members[ "manifest.json" ] , &manifest )
	if manifest[ "instance" ] != iid || len( members[ "app.db" ] ) == 0 || len( members[ "instance.json" ] ) == 0 { t.Fatalf( "%v %v" , manifest , len( members ) ) }
	if _ , has := members[ "instance.key" ]; has { t.Fatal( "the key went in unasked" ) }
	if _ , has := members[ "secret.key" ]; has { t.Fatal( "secret.key went in" ) }
	_ , members = exported( t , claire , iid , true )
	if strings.TrimSpace( string( members[ "instance.key" ] ) ) != instances.Root( fixture.cfg.SecretKey , iid ) { t.Fatal( "the instance's key is not its root" ) }
	if _ , has := members[ "secret.key" ]; has { t.Fatal( "secret.key went in" ) }
	if status , _ = exported( t , fixture.signIn( t , fixture.owner.ID ) , iid , false ); status != fiber.StatusNotFound { t.Fatalf( "the seat exported: %d" , status ) }
	if status , _ = exported( t , claire , instances.NewIID() , false ); status != fiber.StatusNotFound { t.Fatalf( "a made-up instance: %d" , status ) }
}
