package routes

import (
	http "net/http"
	testing "testing"

	fiber "github.com/gofiber/fiber/v3"

	apidoc "ipb/server/apidoc"
	db "ipb/server/db"
	encryption "ipb/server/encryption"
	models "ipb/server/models"
)

// Mirrors (portal contract capability user_data_mirror, spec AUTH-69..76):
// one account's records kept copied into another's. The test parts are the
// copy tests' (withTestParts): playlists mirror through the helper, songs
// have a Copy and no Mirror, games are not copied.

func makeMirror( t *testing.T , client *browser , body fiber.Map ) ( mirror map[ string ]any ) {
	t.Helper()
	status , reply := send( t , client , "/api/admin/mirrors" , body )
	if status != fiber.StatusOK { t.Fatalf( "%v: %d %v" , body , status , reply ) }
	mirror = reply[ "mirror" ].( map[ string ]any )
	return
}

func syncNow( t *testing.T , client *browser , mirror map[ string ]any ) ( report map[ string ]any ) {
	t.Helper()
	status , reply := send( t , client , "/api/admin/mirrors/" + idText( uint64( mirror[ "id" ].( float64 ) ) ) + "/sync" , fiber.Map{} )
	if status != fiber.StatusOK { t.Fatalf( "sync: %d %v" , status , reply ) }
	report = mirrorPart( t , reply[ "mirror" ].( map[ string ]any ) , "playlists" )
	return
}

func mirrorPart( t *testing.T , mirror map[ string ]any , name string ) ( found map[ string ]any ) {
	t.Helper()
	parts , _ := mirror[ "last_report" ].( []any )
	for _ , each := range parts {
		if row := each.( map[ string ]any ); row[ "name" ] == name { found = row }
	}
	if found == nil { t.Fatalf( "no part %s: %v" , name , mirror ) }
	return
}

func savePlaylist( t *testing.T , store *db.Store , playlist *testPlaylist ) {
	t.Helper()
	if err := store.Put( "test_playlists" , encryption.Uint64ToBytes( playlist.ID ) , playlist ); err != nil { t.Fatal( err ) }
}

func dropPlaylist( t *testing.T , store *db.Store , playlist *testPlaylist ) {
	t.Helper()
	if err := store.Delete( "test_playlists" , encryption.Uint64ToBytes( playlist.ID ) ); err != nil { t.Fatal( err ) }
}

func TestAOneWayMirrorKeepsTheCopiesCurrent( t *testing.T ) {
	fixture := newAuthFixture( t )
	withTestParts( t , fixture.store )
	bob , _ := models.CreateUser( fixture.store , "Bob" , models.RoleUser )
	road := putPlaylist( t , fixture.store , fixture.alice.ID , "Road trip" )
	putPlaylist( t , fixture.store , bob.ID , "Road trip" )
	owner := fixture.signIn( t , fixture.owner.ID )

	mirror := makeMirror( t , owner , fiber.Map{ "from_user_id": fixture.alice.ID , "to_user_id": bob.ID } )
	if got := mirrorPart( t , mirror , "playlists" ); got[ "copied" ] != float64( 1 ) { t.Fatalf( "%v" , mirror ) }
	not_mirrored := map[ string ]bool{}
	for _ , each := range mirror[ "not_mirrored" ].( []any ) { not_mirrored[ each.( map[ string ]any )[ "name" ].( string ) ] = true }
	if not_mirrored[ "songs" ] == false || not_mirrored[ "games" ] == false || not_mirrored[ "playlists" ] { t.Fatalf( "not mirrored: %v" , not_mirrored ) }
	copy := playlistsOf( t , fixture.store , bob.ID )[ "Road trip (from Alice)" ]
	if copy == nil || len( copy.Songs ) != 2 { t.Fatalf( "%v" , playlistsOf( t , fixture.store , bob.ID ) ) }

	// Nothing changed, nothing to do.
	if got := syncNow( t , owner , mirror ); got[ "copied" ] != float64( 0 ) || got[ "updated" ] != float64( 0 ) { t.Fatalf( "%v" , got ) }
	// A change follows, keeping the copy's own name.
	road.Songs = []string{ "a" , "b" , "c" }
	savePlaylist( t , fixture.store , road )
	if got := syncNow( t , owner , mirror ); got[ "updated" ] != float64( 1 ) { t.Fatalf( "%v" , got ) }
	if copy = playlistsOf( t , fixture.store , bob.ID )[ "Road trip (from Alice)" ]; copy == nil || len( copy.Songs ) != 3 { t.Fatalf( "%v" , playlistsOf( t , fixture.store , bob.ID ) ) }
	// So does a new name.
	road.Name = "Holiday"
	savePlaylist( t , fixture.store , road )
	syncNow( t , owner , mirror )
	if playlistsOf( t , fixture.store , bob.ID )[ "Holiday" ] == nil { t.Fatalf( "%v" , playlistsOf( t , fixture.store , bob.ID ) ) }
	// One-way, Bob's own change to the copy goes nowhere.
	copy = playlistsOf( t , fixture.store , bob.ID )[ "Holiday" ]
	copy.Songs = []string{ "z" }
	savePlaylist( t , fixture.store , copy )
	syncNow( t , owner , mirror )
	if len( road.Songs ) != 3 || len( playlistsOf( t , fixture.store , fixture.alice.ID )[ "Holiday" ].Songs ) != 3 { t.Fatal( "one-way went back" ) }
	// A delete follows.
	dropPlaylist( t , fixture.store , road )
	if got := syncNow( t , owner , mirror ); got[ "deleted" ] != float64( 1 ) { t.Fatalf( "%v" , got ) }
	if playlistsOf( t , fixture.store , bob.ID )[ "Holiday" ] != nil { t.Fatal( "the copy outlived its record" ) }
	// A copy Bob deletes stays deleted.
	walk := putPlaylist( t , fixture.store , fixture.alice.ID , "Walk" )
	syncNow( t , owner , mirror )
	dropPlaylist( t , fixture.store , playlistsOf( t , fixture.store , bob.ID )[ "Walk" ] )
	walk.Songs = []string{ "x" }
	savePlaylist( t , fixture.store , walk )
	if got := syncNow( t , owner , mirror ); got[ "copied" ] != float64( 0 ) { t.Fatalf( "%v" , got ) }
	if playlistsOf( t , fixture.store , bob.ID )[ "Walk" ] != nil { t.Fatal( "a deleted copy came back" ) }
}

func TestATwoWayMirrorGoesBothWays( t *testing.T ) {
	fixture := newAuthFixture( t )
	withTestParts( t , fixture.store )
	bob , _ := models.CreateUser( fixture.store , "Bob" , models.RoleUser )
	owner := fixture.signIn( t , fixture.owner.ID )
	putPlaylist( t , fixture.store , fixture.alice.ID , "Alice's" )
	putPlaylist( t , fixture.store , bob.ID , "Bob's" )
	mirror := makeMirror( t , owner , fiber.Map{ "from_user_id": fixture.alice.ID , "to_user_id": bob.ID , "two_way": true } )
	if got := mirrorPart( t , mirror , "playlists" ); got[ "copied" ] != float64( 2 ) { t.Fatalf( "%v" , mirror ) }
	if len( playlistsOf( t , fixture.store , fixture.alice.ID ) ) != 2 || len( playlistsOf( t , fixture.store , bob.ID ) ) != 2 { t.Fatal( "not both ways" ) }

	// Bob's change to Alice's record goes back to her.
	mine := playlistsOf( t , fixture.store , bob.ID )[ "Alice's" ]
	mine.Songs = []string{ "from bob" }
	savePlaylist( t , fixture.store , mine )
	if got := syncNow( t , owner , mirror ); got[ "updated" ] != float64( 1 ) { t.Fatalf( "%v" , got ) }
	if songs := playlistsOf( t , fixture.store , fixture.alice.ID )[ "Alice's" ].Songs; len( songs ) != 1 || songs[ 0 ] != "from bob" { t.Fatalf( "%v" , songs ) }

	// Both change: a conflict, and with no updated_at the source wins.
	hers , his := playlistsOf( t , fixture.store , fixture.alice.ID )[ "Bob's" ] , playlistsOf( t , fixture.store , bob.ID )[ "Bob's" ]
	hers.Songs , his.Songs = []string{ "hers" } , []string{ "his" }
	savePlaylist( t , fixture.store , hers )
	savePlaylist( t , fixture.store , his )
	if got := syncNow( t , owner , mirror ); got[ "conflicts" ] != float64( 1 ) { t.Fatalf( "%v" , got ) }
	if songs := playlistsOf( t , fixture.store , bob.ID )[ "Bob's" ].Songs; songs[ 0 ] != "hers" { t.Fatalf( "%v" , songs ) }

	// A delete on either side deletes the other.
	dropPlaylist( t , fixture.store , playlistsOf( t , fixture.store , bob.ID )[ "Alice's" ] )
	if got := syncNow( t , owner , mirror ); got[ "deleted" ] != float64( 1 ) { t.Fatalf( "%v" , got ) }
	if playlistsOf( t , fixture.store , fixture.alice.ID )[ "Alice's" ] != nil { t.Fatal( "two-way delete did not go back" ) }
}

func TestMirrorsDoNotChain( t *testing.T ) {
	fixture := newAuthFixture( t )
	withTestParts( t , fixture.store )
	bob , _ := models.CreateUser( fixture.store , "Bob" , models.RoleUser )
	cat , _ := models.CreateUser( fixture.store , "Cat" , models.RoleUser )
	owner := fixture.signIn( t , fixture.owner.ID )
	putPlaylist( t , fixture.store , fixture.alice.ID , "Alice's" )
	putPlaylist( t , fixture.store , bob.ID , "Bob's" )
	makeMirror( t , owner , fiber.Map{ "from_user_id": fixture.alice.ID , "to_user_id": bob.ID } )
	makeMirror( t , owner , fiber.Map{ "from_user_id": bob.ID , "to_user_id": cat.ID } )
	got := playlistsOf( t , fixture.store , cat.ID )
	if len( got ) != 1 || got[ "Bob's" ] == nil { t.Fatalf( "Cat has %v" , got ) }
	// Gathering both into one account is two mirrors.
	makeMirror( t , owner , fiber.Map{ "from_user_id": fixture.alice.ID , "to_user_id": cat.ID } )
	if got = playlistsOf( t , fixture.store , cat.ID ); len( got ) != 2 { t.Fatalf( "Cat has %v" , got ) }
}

func TestMirrorsRefuseWhatACopyRefuses( t *testing.T ) {
	fixture := newAuthFixture( t )
	bob , _ := models.CreateUser( fixture.store , "Bob" , models.RoleUser )
	peer , _ := models.CreateUser( fixture.store , "Pia" , models.RoleAdmin )
	other , _ := models.CreateUser( fixture.store , "Oli" , models.RoleAdmin )
	owner := fixture.signIn( t , fixture.owner.ID )
	for _ , each := range []struct {
		body   fiber.Map
		status int
		code   string
	}{
		{ fiber.Map{ "from_user_id": bob.ID , "to_user_id": bob.ID } , fiber.StatusBadRequest , apidoc.CodeInvalid },
		{ fiber.Map{ "from_user_id": bob.ID , "to_user_id": fixture.alice.ID , "on_name_clash": "replace" } , fiber.StatusBadRequest , apidoc.CodeInvalid },
		{ fiber.Map{ "from_user_id": 9999 , "to_user_id": bob.ID } , fiber.StatusNotFound , apidoc.CodeNotFound },
		{ fiber.Map{ "from_user_id": fixture.owner.ID , "to_user_id": bob.ID } , fiber.StatusConflict , apidoc.CodeConflict },
	} {
		if status , reply := send( t , owner , "/api/admin/mirrors" , each.body ); status != each.status || reply[ "code" ] != each.code { t.Errorf( "%v: %d %v" , each.body , status , reply ) }
	}
	makeMirror( t , owner , fiber.Map{ "from_user_id": bob.ID , "to_user_id": fixture.alice.ID } )
	if status , reply := send( t , owner , "/api/admin/mirrors" , fiber.Map{ "from_user_id": fixture.alice.ID , "to_user_id": bob.ID } ); status != fiber.StatusConflict { t.Fatalf( "the same pair: %d %v" , status , reply ) }
	admin := fixture.signIn( t , peer.ID )
	if status , reply := send( t , admin , "/api/admin/mirrors" , fiber.Map{ "from_user_id": other.ID , "to_user_id": bob.ID } ); status != fiber.StatusForbidden || reply[ "code" ] != apidoc.CodeOwnerRequired { t.Fatalf( "another admin: %d %v" , status , reply ) }
	alice := fixture.signIn( t , fixture.alice.ID )
	if status , _ := alice.do( t , http.MethodGet , "/api/admin/mirrors" , nil ); status != fiber.StatusForbidden { t.Fatalf( "a user: %d" , status ) }
	if status , _ := send( t , owner , "/api/admin/mirrors/9999/sync" , fiber.Map{} ); status != fiber.StatusNotFound { t.Fatalf( "no mirror: %d" , status ) }
}

func TestEndingAMirrorKeepsOrRemovesTheCopies( t *testing.T ) {
	fixture := newAuthFixture( t )
	withTestParts( t , fixture.store )
	bob , _ := models.CreateUser( fixture.store , "Bob" , models.RoleUser )
	owner := fixture.signIn( t , fixture.owner.ID )
	putPlaylist( t , fixture.store , fixture.alice.ID , "Road trip" )
	putPlaylist( t , fixture.store , bob.ID , "Bob's own" )
	mirror := makeMirror( t , owner , fiber.Map{ "from_user_id": fixture.alice.ID , "to_user_id": bob.ID } )
	path := "/api/admin/mirrors/" + idText( uint64( mirror[ "id" ].( float64 ) ) ) + "/delete"
	if status , reply := send( t , owner , path , fiber.Map{} ); status != fiber.StatusOK || reply[ "removed" ] != float64( 0 ) { t.Fatalf( "%d %v" , status , reply ) }
	if len( playlistsOf( t , fixture.store , bob.ID ) ) != 2 { t.Fatal( "the copies went with the mirror" ) }
	if status , _ := send( t , owner , path , fiber.Map{} ); status != fiber.StatusNotFound { t.Fatalf( "twice: %d" , status ) }

	dropPlaylist( t , fixture.store , playlistsOf( t , fixture.store , bob.ID )[ "Road trip" ] )
	mirror = makeMirror( t , owner , fiber.Map{ "from_user_id": fixture.alice.ID , "to_user_id": bob.ID } )
	path = "/api/admin/mirrors/" + idText( uint64( mirror[ "id" ].( float64 ) ) ) + "/delete"
	if status , reply := send( t , owner , path , fiber.Map{ "remove_copies": true } ); status != fiber.StatusOK || reply[ "removed" ] != float64( 1 ) { t.Fatalf( "%d %v" , status , reply ) }
	if got := playlistsOf( t , fixture.store , bob.ID ); len( got ) != 1 || got[ "Bob's own" ] == nil { t.Fatalf( "%v" , got ) }
	if got := playlistsOf( t , fixture.store , fixture.alice.ID ); len( got ) != 1 { t.Fatal( "the original went too" ) }
}

func TestTheMirrorsJobSyncsEveryMirror( t *testing.T ) {
	fixture := newAuthFixture( t )
	withTestParts( t , fixture.store )
	bob , _ := models.CreateUser( fixture.store , "Bob" , models.RoleUser )
	owner := fixture.signIn( t , fixture.owner.ID )
	makeMirror( t , owner , fiber.Map{ "from_user_id": fixture.alice.ID , "to_user_id": bob.ID } )
	putPlaylist( t , fixture.store , fixture.alice.ID , "Later" )
	synced , err := models.SyncAllMirrors( fixture.store )
	if err != nil || synced != 1 { t.Fatalf( "%d %v" , synced , err ) }
	if playlistsOf( t , fixture.store , bob.ID )[ "Later" ] == nil { t.Fatal( "not synced" ) }
	// Deleting an account ends its mirrors and leaves the copies.
	if _ , err = models.DeleteUser( fixture.store , fixture.alice.ID , 0 ); err != nil { t.Fatal( err ) }
	mirrors , _ := models.ListMirrors( fixture.store , 0 )
	if len( mirrors ) != 0 || playlistsOf( t , fixture.store , bob.ID )[ "Later" ] == nil { t.Fatalf( "%v" , mirrors ) }
}
