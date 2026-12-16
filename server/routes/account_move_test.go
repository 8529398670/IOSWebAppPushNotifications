package routes

import (
	bytes "bytes"
	errors "errors"
	http "net/http"
	testing "testing"
	time "time"

	fiber "github.com/gofiber/fiber/v3"

	apidoc "ipb/server/apidoc"
	db "ipb/server/db"
	instances "ipb/server/instances"
	models "ipb/server/models"
	webhooks "ipb/server/webhooks"
)

// POST /api/owner/instances/{iid}/users/{user_id}/move (portal contract
// capability account_move, spec INST-42..46): one account, with what it
// made, into another instance of this container, in one call.

func movePath( iid string , user_id uint64 ) ( path string ) {
	path = "/api/owner/instances/" + iid + "/users/" + idText( user_id ) + "/move"
	return
}

// moveSetup is two instances with the test's parts registered in both, the
// owner signed in to control, and Alice's playlists and a song in the first.
type moveSetup struct {
	fixture *authFixture
	owner   *browser
	from    string
	to      instances.Instance
	store   *db.Store
	road    *testPlaylist
}

func newMoveSetup( t *testing.T , fixture *authFixture ) ( setup *moveSetup ) {
	t.Helper()
	owner , _ := controlOwner( t , fixture )
	to , store , _ := secondInstance( t , fixture )
	withTransferParts( t , fixture.store , store )
	setup = &moveSetup{ fixture: fixture , owner: owner , from: fixture.store.Scope() , to: to , store: store }
	setup.road = putPlaylist( t , fixture.store , fixture.alice.ID , "Road trip" )
	putPlaylist( t , fixture.store , fixture.alice.ID , "Favorites" )
	putSong( t , fixture.store , fixture.alice.ID , setup.road.ID )
	return
}

func ( setup *moveSetup ) move( t *testing.T , user_id uint64 , body fiber.Map ) ( status int , reply map[ string ]any ) {
	t.Helper()
	if _ , named := body[ "to_iid" ]; named == false { body[ "to_iid" ] = setup.to.IID }
	status , reply = send( t , setup.owner , movePath( setup.from , user_id ) , body )
	return
}

func accountCount( t *testing.T , store *db.Store ) ( count int ) {
	t.Helper()
	users , err := models.ListUsers( store )
	if err != nil { t.Fatal( err ) }
	count = len( users )
	return
}

func TestAMoveCreatesTheAccountAndDeletesTheSource( t *testing.T ) {
	fixture := newAuthFixture( t )
	setup := newMoveSetup( t , fixture )
	if err := models.SetShortcuts( fixture.store , fixture.alice.ID , map[ string ]string{ "search": "Mod+K" } ); err != nil { t.Fatal( err ) }
	expires := time.Now().Add( 48 * time.Hour ).UTC().Truncate( time.Second )
	alice , _ := models.GetUser( fixture.store , fixture.alice.ID )
	alice.ExpiresAt = &expires
	if err := models.SaveUser( fixture.store , alice ); err != nil { t.Fatal( err ) }
	fixture.handlers.Webhooks = webhooks.New( fixture.handlers.Instances , fixture.handlers.Settings )
	_ , source_hook , err := models.CreateWebhook( fixture.store , "x" , "https://a.example" , []string{ models.EventUserExported , models.EventUserDeleted } , fixture.owner.ID )
	if err != nil { t.Fatal( err ) }
	target_seat , _ := models.OwnerID( setup.store )
	_ , target_hook , err := models.CreateWebhook( setup.store , "x" , "https://a.example" , []string{ models.EventUserImported } , target_seat )
	if err != nil { t.Fatal( err ) }

	status , reply := setup.move( t , fixture.alice.ID , fiber.Map{} )
	if status != fiber.StatusOK || reply[ "created" ] != true || reply[ "source_deleted" ] != true || reply[ "dry_run" ] != false { t.Fatalf( "%d %v" , status , reply ) }
	if got := part( t , reply , "playlists" ); got[ "imported" ] != float64( 2 ) { t.Fatalf( "%v" , reply ) }
	if behind := notTransferred( t , reply[ "not_transferred" ] ); behind[ "test_notes" ] != models.NotTransferableYet || behind[ "test_games" ] != "shared with other players" { t.Fatalf( "%v" , behind ) }
	moved_id := uint64( reply[ "user_id" ].( float64 ) )
	moved , err := models.GetUser( setup.store , moved_id )
	if err != nil { t.Fatal( err ) }
	if moved.DisplayName != "Alice" || moved.Role != models.RoleUser || moved.ExpiresAt == nil || moved.ExpiresAt.Equal( expires ) == false { t.Fatalf( "%+v" , moved ) }
	if moved.Shortcuts[ "search" ] != "Mod+K" { t.Fatalf( "shortcuts %v" , moved.Shortcuts ) }
	playlists := playlistsOf( t , setup.store , moved_id )
	songs := songsOf( t , setup.store , moved_id )
	if len( playlists ) != 2 || playlists[ "Road trip" ] == nil || len( songs ) != 1 || songs[ 0 ].PlaylistID != playlists[ "Road trip" ].ID { t.Fatalf( "%v %+v" , playlists , songs ) }
	if _ , err = models.GetUser( fixture.store , fixture.alice.ID ); errors.Is( err , db.ErrNotFound ) == false { t.Fatalf( "the source is still there: %v" , err ) }
	// The source was deleted as moved (AUTH-89): what it took is gone too.
	if got := playlistsOf( t , fixture.store , fixture.alice.ID ); len( got ) != 0 { t.Fatalf( "the source kept %v" , got ) }
	// The moved account signs in to its new instance.
	if signInTo( t , fixture , setup.store , moved_id ) == nil { t.Fatal( "no sign-in" ) }
	events := map[ string ]bool{}
	for _ , store_hook := range []struct {
		store *db.Store
		id    string
	}{ { fixture.store , source_hook.ID } , { setup.store , target_hook.ID } } {
		rows , _ := models.ListWebhookDeliveries( store_hook.store , store_hook.id )
		for _ , row := range rows { events[ row.Event ] = true }
	}
	if events[ models.EventUserExported ] == false || events[ models.EventUserImported ] == false || events[ models.EventUserDeleted ] == false { t.Fatalf( "events %v" , events ) }
	if deletedEvents( t , fixture.store , source_hook.ID )[ fixture.alice.ID ][ "moved" ] != true { t.Fatal( "user.deleted does not say moved" ) }
}

// AUTH-87: a part that is never copied, but has an Export and an Import,
// moves with its owner.
func TestAMoveTakesAPartThatIsNeverCopied( t *testing.T ) {
	fixture := newAuthFixture( t )
	setup := newMoveSetup( t , fixture )
	withTestBoards( t , fixture.store , setup.store )
	putBoard( t , fixture.store , fixture.alice.ID , "Chores" )
	status , reply := setup.move( t , fixture.alice.ID , fiber.Map{} )
	if status != fiber.StatusOK || part( t , reply , "test_boards" )[ "imported" ] != float64( 1 ) { t.Fatalf( "%d %v" , status , reply ) }
	if _ , left := notTransferred( t , reply[ "not_transferred" ] )[ "test_boards" ]; left { t.Fatalf( "%v" , reply ) }
	if got := boardsOf( t , setup.store , uint64( reply[ "user_id" ].( float64 ) ) ); len( got ) != 1 || got[ 0 ] != "Chores" { t.Fatalf( "boards %v" , got ) }
}

func TestAMoveMergesIntoAnExistingAccountAndKeepsTheSource( t *testing.T ) {
	fixture := newAuthFixture( t )
	setup := newMoveSetup( t , fixture )
	into , _ := models.CreateUser( setup.store , "Ali" , models.RoleUser )
	putPlaylist( t , setup.store , into.ID , "favorites" )
	before := accountCount( t , setup.store )
	status , reply := setup.move( t , fixture.alice.ID , fiber.Map{ "into_user_id": into.ID , "on_name_clash": "skip" , "keep_source": true } )
	if status != fiber.StatusOK || reply[ "created" ] != false || reply[ "source_deleted" ] != false || reply[ "user_id" ] != float64( into.ID ) { t.Fatalf( "%d %v" , status , reply ) }
	got := part( t , reply , "playlists" )
	if got[ "imported" ] != float64( 1 ) || got[ "skipped" ] != float64( 1 ) { t.Fatalf( "%v" , got ) }
	if accountCount( t , setup.store ) != before { t.Fatal( "a merge made an account" ) }
	if have := playlistsOf( t , setup.store , into.ID ); len( have ) != 2 || have[ "Road trip" ] == nil { t.Fatalf( "%v" , have ) }
	if len( playlistsOf( t , fixture.store , fixture.alice.ID ) ) != 2 { t.Fatal( "keep_source lost the source's records" ) }
	if _ , err := models.GetUser( fixture.store , fixture.alice.ID ); err != nil { t.Fatal( "keep_source deleted the source" ) }
}

func TestADryRunMoveWritesNothingAnywhere( t *testing.T ) {
	fixture := newAuthFixture( t )
	setup := newMoveSetup( t , fixture )
	before := accountCount( t , setup.store )
	status , reply := setup.move( t , fixture.alice.ID , fiber.Map{ "dry_run": true } )
	if status != fiber.StatusOK || reply[ "dry_run" ] != true || reply[ "user_id" ] != float64( 0 ) || reply[ "created" ] != true || reply[ "source_deleted" ] != false { t.Fatalf( "%d %v" , status , reply ) }
	if part( t , reply , "playlists" )[ "imported" ] != float64( 2 ) || part( t , reply , "songs" )[ "imported" ] != float64( 1 ) { t.Fatalf( "%v" , reply ) }
	if accountCount( t , setup.store ) != before { t.Fatal( "a dry run made an account" ) }
	if _ , err := models.GetUser( fixture.store , fixture.alice.ID ); err != nil { t.Fatal( "a dry run deleted the source" ) }
	if len( playlistsOf( t , fixture.store , fixture.alice.ID ) ) != 2 { t.Fatal( "a dry run changed the source" ) }
	// Into an existing account too.
	into , _ := models.CreateUser( setup.store , "Ali" , models.RoleUser )
	if status , reply = setup.move( t , fixture.alice.ID , fiber.Map{ "dry_run": true , "into_user_id": into.ID } ); status != fiber.StatusOK || reply[ "user_id" ] != float64( into.ID ) { t.Fatalf( "%d %v" , status , reply ) }
	if have := playlistsOf( t , setup.store , into.ID ); len( have ) != 0 { t.Fatalf( "a dry run wrote %v" , have ) }
}

// INST-44, in its order: each refusal before anything is written.
func TestAMoveRefusesWhatINST44Says( t *testing.T ) {
	fixture := newAuthFixture( t )
	setup := newMoveSetup( t , fixture )
	bob , _ := models.CreateUser( fixture.store , "Bob" , models.RoleUser )
	source_seat , _ := models.OwnerID( fixture.store )
	target_seat , _ := models.OwnerID( setup.store )
	purged , err := fixture.handlers.Instances.Create( "Purged" )
	if err != nil { t.Fatal( err ) }
	if err = fixture.handlers.Instances.Archive( purged.IID ); err != nil { t.Fatal( err ) }
	if _ , err = fixture.handlers.Instances.PurgeArchived( time.Now().Add( time.Hour ) , time.Minute ); err != nil { t.Fatal( err ) }
	archived , err := fixture.handlers.Instances.Create( "Archived" )
	if err != nil { t.Fatal( err ) }
	if err = fixture.handlers.Instances.Archive( archived.IID ); err != nil { t.Fatal( err ) }
	if got , _ := fixture.handlers.Instances.Get( purged.IID ); got.Status != instances.StatusPurged { t.Fatalf( "not purged: %+v" , got ) }
	refuses := func( label string , from string , user_id uint64 , body fiber.Map , status int , code string ) {
		t.Helper()
		got , reply := send( t , setup.owner , movePath( from , user_id ) , body )
		if got != status || reply[ "code" ] != code { t.Errorf( "%s: %d %v, want %d %s" , label , got , reply , status , code ) }
	}
	to := setup.to.IID
	refuses( "unknown iid" , "AAAAAAAAAAAA" , bob.ID , fiber.Map{ "to_iid": to } , 404 , apidoc.CodeNotFound )
	refuses( "unknown to_iid" , setup.from , bob.ID , fiber.Map{ "to_iid": "BBBBBBBBBBBB" } , 404 , apidoc.CodeNotFound )
	refuses( "unknown account" , setup.from , 9999 , fiber.Map{ "to_iid": to } , 404 , apidoc.CodeNotFound )
	refuses( "unknown into_user_id" , setup.from , bob.ID , fiber.Map{ "to_iid": to , "into_user_id": 9999 } , 404 , apidoc.CodeNotFound )
	// 404 comes before 400.
	refuses( "unknown account, same instance" , setup.from , 9999 , fiber.Map{ "to_iid": setup.from } , 404 , apidoc.CodeNotFound )
	refuses( "the same instance" , setup.from , bob.ID , fiber.Map{ "to_iid": setup.from } , 400 , apidoc.CodeInvalid )
	refuses( "a bad clash mode" , setup.from , bob.ID , fiber.Map{ "to_iid": to , "on_name_clash": "replace" } , 400 , apidoc.CodeInvalid )
	// 400 comes before the instances' state.
	refuses( "the same instance, archived" , archived.IID , bob.ID , fiber.Map{ "to_iid": archived.IID } , 400 , apidoc.CodeInvalid )
	refuses( "an archived target" , setup.from , bob.ID , fiber.Map{ "to_iid": archived.IID } , 409 , apidoc.CodeConflict )
	refuses( "a purged target" , setup.from , bob.ID , fiber.Map{ "to_iid": purged.IID } , 410 , apidoc.CodeInstancePurged )
	if err = fixture.handlers.Instances.SetOffline( to , true ); err != nil { t.Fatal( err ) }
	refuses( "an offline target" , setup.from , bob.ID , fiber.Map{ "to_iid": to } , 503 , apidoc.CodeInstanceOffline )
	if err = fixture.handlers.Instances.SetOffline( to , false ); err != nil { t.Fatal( err ) }
	refuses( "the source's seat" , setup.from , source_seat , fiber.Map{ "to_iid": to } , 409 , apidoc.CodeOwnerSeat )
	refuses( "into the target's seat" , setup.from , bob.ID , fiber.Map{ "to_iid": to , "into_user_id": target_seat } , 409 , apidoc.CodeOwnerSeat )
	_ , _ , portal , err := models.ConnectPortal( fixture.store , source_seat , models.DefaultPortalName , time.Hour )
	if err != nil { t.Fatal( err ) }
	refuses( "a service account" , setup.from , portal.ID , fiber.Map{ "to_iid": to } , 409 , apidoc.CodeConflict )
	_ , _ , target_portal , err := models.ConnectPortal( setup.store , target_seat , models.DefaultPortalName , time.Hour )
	if err != nil { t.Fatal( err ) }
	refuses( "into a service account" , setup.from , bob.ID , fiber.Map{ "to_iid": to , "into_user_id": target_portal.ID } , 409 , apidoc.CodeConflict )
	taken , _ := models.CreateUser( setup.store , "Another Bob" , models.RoleUser )
	bob.Username = "bobby"
	if err = models.SaveUser( fixture.store , bob ); err != nil { t.Fatal( err ) }
	taken.Username = "bobby"
	if err = models.SaveUser( setup.store , taken ); err != nil { t.Fatal( err ) }
	refuses( "a username the target has" , setup.from , bob.ID , fiber.Map{ "to_iid": to } , 409 , apidoc.CodeConflict )
	// Merging into an account takes no username, so it goes ahead.
	if status , reply := setup.move( t , bob.ID , fiber.Map{ "into_user_id": taken.ID , "dry_run": true } ); status != fiber.StatusOK { t.Errorf( "a merge refused for its username: %d %v" , status , reply ) }
	if err = fixture.handlers.Instances.SetLimits( to , instances.Limits{ MaxAccounts: accountCount( t , setup.store ) - 1 } ); err != nil { t.Fatal( err ) }
	refuses( "a full target" , setup.from , fixture.alice.ID , fiber.Map{ "to_iid": to } , 409 , apidoc.CodeInstanceFull )
	if status , reply := setup.move( t , fixture.alice.ID , fiber.Map{ "into_user_id": taken.ID , "dry_run": true } ); status != fiber.StatusOK { t.Errorf( "a merge refused for a full instance: %d %v" , status , reply ) }
	// Nothing was written by any of them.
	if _ , err = models.GetUser( fixture.store , fixture.alice.ID ); err != nil { t.Fatal( "a refusal deleted the source" ) }
	if len( playlistsOf( t , fixture.store , fixture.alice.ID ) ) != 2 { t.Fatal( "a refusal changed the source" ) }
}

func TestAFailedMoveLeavesBothInstancesAsTheyWere( t *testing.T ) {
	fixture := newAuthFixture( t )
	setup := newMoveSetup( t , fixture )
	into , _ := models.CreateUser( setup.store , "Ali" , models.RoleUser )
	t.Cleanup( models.RegisterUserData( models.UserData{ Name: "broken" , Copy: copyTestNotes ,
		Export: func( tx *db.Tx , user *models.User , out *models.PartWriter ) error { return out.Write( map[ string ]any{ "id": 1 } ) } ,
		Import: func( *db.Tx , *models.User , *models.PartReader , *models.IDMap , models.CopyOptions ) ( models.PartReport , error ) {
			return models.PartReport{} , errors.New( "broken on purpose" )
		} } ) )
	before := accountCount( t , setup.store )
	if status , reply := setup.move( t , fixture.alice.ID , fiber.Map{} ); status != fiber.StatusInternalServerError { t.Fatalf( "%d %v" , status , reply ) }
	if status , reply := setup.move( t , fixture.alice.ID , fiber.Map{ "into_user_id": into.ID } ); status != fiber.StatusInternalServerError { t.Fatalf( "%d %v" , status , reply ) }
	if accountCount( t , setup.store ) != before { t.Fatal( "a failed move made an account" ) }
	if have := playlistsOf( t , setup.store , into.ID ); len( have ) != 0 { t.Fatalf( "a failed move wrote %v" , have ) }
	if _ , err := models.GetUser( fixture.store , fixture.alice.ID ); err != nil { t.Fatal( "a failed move deleted the source" ) }
	if len( playlistsOf( t , fixture.store , fixture.alice.ID ) ) != 2 || len( songsOf( t , fixture.store , fixture.alice.ID ) ) != 1 { t.Fatal( "a failed move changed the source" ) }
	// The source's snapshot was let go: its database still takes writes.
	putPlaylist( t , fixture.store , fixture.alice.ID , "After" )
}

// An export that fails ends the import: the move answers the export's
// failure, and nothing is kept.
func TestAMoveWhoseExportFailsKeepsNothing( t *testing.T ) {
	fixture := newAuthFixture( t )
	setup := newMoveSetup( t , fixture )
	t.Cleanup( models.RegisterUserData( models.UserData{ Name: "unreadable" , Copy: copyTestNotes ,
		Export: func( *db.Tx , *models.User , *models.PartWriter ) error { return errors.New( "unreadable on purpose" ) } ,
		Import: func( *db.Tx , *models.User , *models.PartReader , *models.IDMap , models.CopyOptions ) ( models.PartReport , error ) {
			return models.PartReport{} , nil
		} } ) )
	before := accountCount( t , setup.store )
	if status , reply := setup.move( t , fixture.alice.ID , fiber.Map{} ); status != fiber.StatusInternalServerError { t.Fatalf( "%d %v" , status , reply ) }
	if accountCount( t , setup.store ) != before { t.Fatal( "a failed export made an account" ) }
	if _ , err := models.GetUser( fixture.store , fixture.alice.ID ); err != nil { t.Fatal( "a failed export deleted the source" ) }
}

// A control key moves accounts; a key of an instance, even its admin's,
// never reaches the route.
func TestOnlyControlMovesAnAccount( t *testing.T ) {
	setup := newControlPortal( t )
	fixture := setup.fixture
	from := fixture.store.Scope()
	status , reply := fixture.withKey( t , setup.controlKey , http.MethodPost , movePath( from , fixture.alice.ID ) , fiber.Map{ "to_iid": setup.iid , "keep_source": true } )
	if status != fiber.StatusOK || reply[ "created" ] != true { t.Fatalf( "the control key: %d %v" , status , reply ) }
	seat_id , _ := models.OwnerID( fixture.store )
	admin_key , _ , err := models.IssueAPIKey( fixture.store , seat_id , "seat" , models.RoleAdmin , time.Hour )
	if err != nil { t.Fatal( err ) }
	_ , _ , portal , err := models.ConnectPortal( fixture.store , seat_id , models.DefaultPortalName , time.Hour )
	if err != nil { t.Fatal( err ) }
	portal_key , _ , err := models.IssueAPIKey( fixture.store , portal.ID , "portal" , models.RoleAdmin , time.Hour )
	if err != nil { t.Fatal( err ) }
	for label , key := range map[ string ]string{ "the seat's key": admin_key , "an instance's portal key": portal_key } {
		status , reply = fixture.withKey( t , key , http.MethodPost , movePath( from , fixture.alice.ID ) , fiber.Map{ "to_iid": setup.iid } )
		if status != fiber.StatusNotFound { t.Errorf( "%s: %d %v" , label , status , reply ) }
	}
	if _ , err = models.GetUser( fixture.store , fixture.alice.ID ); err != nil { t.Fatal( "the source is gone" ) }
}

// Files arrive sealed under the target's keys, and open there.
func TestAMoveTakesTheFiles( t *testing.T ) {
	fixture := newFilesFixture( t )
	owner , _ := controlOwner( t , fixture )
	to , store , _ := secondInstance( t , fixture )
	content := bytes.Repeat( []byte( "moving day " ) , 100000 )
	original := uploaded( t , fixture.signIn( t , fixture.alice.ID ) , "notes.txt" , content )
	source , _ := models.GetFile( fixture.store , original )

	// The target's storage holds a move as it holds an import.
	if err := fixture.handlers.Instances.SetLimits( to.IID , instances.Limits{ StorageBytes: 1000 } ); err != nil { t.Fatal( err ) }
	status , reply := send( t , owner , movePath( fixture.store.Scope() , fixture.alice.ID ) , fiber.Map{ "to_iid": to.IID } )
	if status != fiber.StatusRequestEntityTooLarge || reply[ "code" ] != apidoc.CodeInstanceQuota { t.Fatalf( "%d %v" , status , reply ) }
	if _ , err := models.GetUser( fixture.store , fixture.alice.ID ); err != nil { t.Fatal( "a refused move deleted the source" ) }
	if err := fixture.handlers.Instances.SetLimits( to.IID , instances.Limits{} ); err != nil { t.Fatal( err ) }

	status , reply = send( t , owner , movePath( fixture.store.Scope() , fixture.alice.ID ) , fiber.Map{ "to_iid": to.IID } )
	if status != fiber.StatusOK || part( t , reply , "files" )[ "imported" ] != float64( 1 ) || reply[ "source_deleted" ] != true { t.Fatalf( "%d %v" , status , reply ) }
	moved_id := uint64( reply[ "user_id" ].( float64 ) )
	files , _ := models.ListFiles( store , moved_id )
	if len( files ) != 1 || files[ 0 ].ID == source.ID || files[ 0 ].Key == source.Key || files[ 0 ].Size != source.Size { t.Fatalf( "%+v" , files ) }
	response , body := raw( t , signInTo( t , fixture , store , moved_id ) , http.MethodGet , "/api/files/" + files[ 0 ].ID + "/download" , nil , nil )
	if response.StatusCode != fiber.StatusOK || bytes.Equal( body , content ) == false { t.Fatalf( "%d, %d bytes" , response.StatusCode , len( body ) ) }
}
