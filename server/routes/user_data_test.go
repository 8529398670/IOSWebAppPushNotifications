package routes

import (
	json "encoding/json"
	errors "errors"
	http "net/http"
	testing "testing"
	time "time"

	fiber "github.com/gofiber/fiber/v3"
	bolt "go.etcd.io/bbolt"

	apidoc "ipb/server/apidoc"
	db "ipb/server/db"
	encryption "ipb/server/encryption"
	models "ipb/server/models"
	webhooks "ipb/server/webhooks"
)

// POST /api/admin/users/{user_id}/copy-from (portal contract capability
// user_data_copy, spec AUTH-55..61): one account's data copied to another,
// every registered part in one transaction.

// copyPath is the copy route for the account that receives the copy.
func copyPath( to uint64 ) ( path string ) {
	path = "/api/admin/users/" + idText( to ) + "/copy-from"
	return
}

// testPlaylist is an app's record of the common kind: an id, an owner and a
// name, in a bucket of the app's own.
type testPlaylist struct {
	ID     uint64 `json:"id"`
	UserID uint64 `json:"user_id"`
	Name   string `json:"name"`
	Songs  []string `json:"songs,omitempty"`
}

// testSong points at a playlist: an app's own Copy, reading the IDMap.
type testSong struct {
	ID         string `json:"id"`
	UserID     uint64 `json:"user_id"`
	PlaylistID uint64 `json:"playlist_id"`
}

// withTestParts makes the test's buckets and registers its parts: playlists
// by the helper, songs by a Copy of their own that points each copy at the
// copied playlist, and games, not copied.
func withTestParts( t *testing.T , store *db.Store ) {
	t.Helper()
	err := store.Update( func( tx *bolt.Tx ) ( tx_err error ) {
		for _ , name := range []string{ "test_playlists" , "test_songs" } {
			if _ , tx_err = tx.CreateBucketIfNotExists( []byte( name ) ); tx_err != nil { return }
		}
		return
	} )
	if err != nil { t.Fatal( err ) }
	t.Cleanup( models.RegisterUserDataRecords( models.UserDataRecords{ Name: "playlists" , Bucket: "test_playlists" } ) )
	t.Cleanup( models.RegisterUserData( models.UserData{ Name: "songs" , Copy: copyTestSongs } ) )
	t.Cleanup( models.RegisterUserDataNotCopied( "games" , "shared with other players" ) )
}

func copyTestSongs( tx *db.Tx , from *models.User , to *models.User , ids *models.IDMap , options models.CopyOptions ) ( report models.PartReport , err error ) {
	theirs := []*testSong{}
	err = tx.ForEach( "test_songs" , func() any { return &testSong{} } , func( _ []byte , item any ) bool {
		if song := item.( *testSong ); song.UserID == from.ID { theirs = append( theirs , song ) }
		return true
	} )
	if err != nil { return }
	for _ , song := range theirs {
		playlist , found := ids.GetID( "playlists" , song.PlaylistID )
		if found == false {
			report.Skipped++
			continue
		}
		made := &testSong{ ID: encryption.GenerateURLToken( 12 ) , UserID: to.ID , PlaylistID: playlist }
		if err = tx.Put( "test_songs" , []byte( made.ID ) , made ); err != nil { return }
		report.Copied++
	}
	return
}

func putPlaylist( t *testing.T , store *db.Store , user_id uint64 , name string ) ( playlist *testPlaylist ) {
	t.Helper()
	err := store.Write( func( tx *db.Tx ) ( tx_err error ) {
		id , tx_err := tx.NextSequence( "test_playlists" )
		if tx_err != nil { return }
		playlist = &testPlaylist{ ID: id , UserID: user_id , Name: name , Songs: []string{ "a" , "b" } }
		tx_err = tx.Put( "test_playlists" , encryption.Uint64ToBytes( id ) , playlist )
		return
	} )
	if err != nil { t.Fatal( err ) }
	return
}

func playlistsOf( t *testing.T , store *db.Store , user_id uint64 ) ( names map[ string ]*testPlaylist ) {
	t.Helper()
	names = map[ string ]*testPlaylist{}
	err := store.ForEach( "test_playlists" , func() any { return &testPlaylist{} } , func( _ []byte , item any ) bool {
		if playlist := item.( *testPlaylist ); playlist.UserID == user_id { names[ playlist.Name ] = playlist }
		return true
	} )
	if err != nil { t.Fatal( err ) }
	return
}

func songsOf( t *testing.T , store *db.Store , user_id uint64 ) ( songs []*testSong ) {
	t.Helper()
	err := store.ForEach( "test_songs" , func() any { return &testSong{} } , func( _ []byte , item any ) bool {
		if song := item.( *testSong ); song.UserID == user_id { songs = append( songs , song ) }
		return true
	} )
	if err != nil { t.Fatal( err ) }
	return
}

// part is the named part of a reply.
func part( t *testing.T , reply map[ string ]any , name string ) ( found map[ string ]any ) {
	t.Helper()
	parts , _ := reply[ "parts" ].( []any )
	for _ , each := range parts {
		if row := each.( map[ string ]any ); row[ "name" ] == name { found = row }
	}
	if found == nil { t.Fatalf( "no part %s: %v" , name , reply ) }
	return
}

func TestCopyingRefusesWhatTheContractSays( t *testing.T ) {
	fixture := newAuthFixture( t )
	bob , _ := models.CreateUser( fixture.store , "Bob" , models.RoleUser )
	peer , _ := models.CreateUser( fixture.store , "Pia" , models.RoleAdmin )
	other , _ := models.CreateUser( fixture.store , "Oli" , models.RoleAdmin )
	owner := fixture.signIn( t , fixture.owner.ID )
	for _ , each := range []struct {
		to     uint64
		body   fiber.Map
		status int
		code   string
	}{
		{ bob.ID , fiber.Map{ "from_user_id": bob.ID } , fiber.StatusBadRequest , apidoc.CodeInvalid },
		{ bob.ID , fiber.Map{ "from_user_id": fixture.alice.ID , "on_name_clash": "replace" } , fiber.StatusBadRequest , apidoc.CodeInvalid },
		{ bob.ID , fiber.Map{ "from_user_id": 9999 } , fiber.StatusNotFound , apidoc.CodeNotFound },
		{ 9999 , fiber.Map{ "from_user_id": bob.ID } , fiber.StatusNotFound , apidoc.CodeNotFound },
		{ bob.ID , fiber.Map{ "from_user_id": fixture.owner.ID } , fiber.StatusConflict , apidoc.CodeConflict },
		{ fixture.owner.ID , fiber.Map{ "from_user_id": bob.ID } , fiber.StatusConflict , apidoc.CodeConflict },
	} {
		status , reply := send( t , owner , copyPath( each.to ) , each.body )
		if status != each.status || reply[ "code" ] != each.code { t.Errorf( "%d <- %v: %d %v, want %d %s" , each.to , each.body , status , reply , each.status , each.code ) }
	}
	// Only the owner acts on another admin, on either side of the copy.
	admin := fixture.signIn( t , peer.ID )
	for _ , pair := range [][ 2 ]uint64{ { bob.ID , other.ID } , { other.ID , bob.ID } } {
		status , reply := send( t , admin , copyPath( pair[ 0 ] ) , fiber.Map{ "from_user_id": pair[ 1 ] } )
		if status != fiber.StatusForbidden || reply[ "code" ] != apidoc.CodeOwnerRequired { t.Errorf( "%v: %d %v" , pair , status , reply ) }
	}
	if status , reply := send( t , owner , copyPath( bob.ID ) , fiber.Map{ "from_user_id": other.ID } ); status != fiber.StatusOK { t.Fatalf( "the owner: %d %v" , status , reply ) }
	// An ordinary account is no admin.
	alice := fixture.signIn( t , fixture.alice.ID )
	if status , reply := send( t , alice , copyPath( bob.ID ) , fiber.Map{ "from_user_id": fixture.alice.ID } ); status != fiber.StatusForbidden || reply[ "code" ] != apidoc.CodeNotAdmin { t.Fatalf( "a user: %d %v" , status , reply ) }
	// The portal's service account: it may copy, and is never copied.
	credential , _ , portal , err := models.ConnectPortal( fixture.store , fixture.owner.ID , models.DefaultPortalName , 24 * time.Hour )
	if err != nil { t.Fatal( err ) }
	if status , reply := fixture.withKey( t , credential , http.MethodPost , copyPath( bob.ID ) , fiber.Map{ "from_user_id": fixture.alice.ID } ); status != fiber.StatusOK { t.Fatalf( "the portal's key: %d %v" , status , reply ) }
	if status , reply := fixture.withKey( t , credential , http.MethodPost , copyPath( bob.ID ) , fiber.Map{ "from_user_id": portal.ID } ); status != fiber.StatusConflict { t.Fatalf( "a service account: %d %v" , status , reply ) }
}

func TestCopyingIsAllOrNothing( t *testing.T ) {
	fixture := newAuthFixture( t )
	withTestParts( t , fixture.store )
	bob , _ := models.CreateUser( fixture.store , "Bob" , models.RoleUser )
	putPlaylist( t , fixture.store , fixture.alice.ID , "Road trip" )
	if err := models.SetShortcuts( fixture.store , fixture.alice.ID , map[ string ]string{ "search": "Mod+K" } ); err != nil { t.Fatal( err ) }
	remove := models.RegisterUserData( models.UserData{ Name: "broken" , Copy: func( *db.Tx , *models.User , *models.User , *models.IDMap , models.CopyOptions ) ( models.PartReport , error ) {
		return models.PartReport{} , errors.New( "broken on purpose" )
	} } )
	owner := fixture.signIn( t , fixture.owner.ID )
	if status , reply := send( t , owner , copyPath( bob.ID ) , fiber.Map{ "from_user_id": fixture.alice.ID } ); status != fiber.StatusInternalServerError { t.Fatalf( "%d %v" , status , reply ) }
	if got := playlistsOf( t , fixture.store , bob.ID ); len( got ) != 0 { t.Fatalf( "a failed copy left %v" , got ) }
	stored , _ := models.GetUser( fixture.store , bob.ID )
	if len( stored.Shortcuts ) != 0 { t.Fatalf( "a failed copy left shortcuts: %v" , stored.Shortcuts ) }
	remove()
	status , reply := send( t , owner , copyPath( bob.ID ) , fiber.Map{ "from_user_id": fixture.alice.ID } )
	if status != fiber.StatusOK || part( t , reply , "playlists" )[ "copied" ] != float64( 1 ) { t.Fatalf( "%d %v" , status , reply ) }
	stored , _ = models.GetUser( fixture.store , bob.ID )
	if stored.Shortcuts[ "search" ] != "Mod+K" { t.Fatalf( "shortcuts: %v" , stored.Shortcuts ) }
}

func TestCopyingAnswersEveryPartInOrder( t *testing.T ) {
	fixture := newAuthFixture( t )
	withTestParts( t , fixture.store )
	bob , _ := models.CreateUser( fixture.store , "Bob" , models.RoleUser )
	road := putPlaylist( t , fixture.store , fixture.alice.ID , "Road trip" )
	err := fixture.store.Write( func( tx *db.Tx ) ( tx_err error ) {
		tx_err = tx.Put( "test_songs" , []byte( "s1" ) , &testSong{ ID: "s1" , UserID: fixture.alice.ID , PlaylistID: road.ID } )
		return
	} )
	if err != nil { t.Fatal( err ) }
	owner := fixture.signIn( t , fixture.owner.ID )
	status , reply := send( t , owner , copyPath( bob.ID ) , fiber.Map{ "from_user_id": fixture.alice.ID } )
	if status != fiber.StatusOK || reply[ "dry_run" ] != false { t.Fatalf( "%d %v" , status , reply ) }
	names := []string{}
	for _ , each := range reply[ "parts" ].( []any ) { names = append( names , each.( map[ string ]any )[ "name" ].( string ) ) }
	wanted := []string{}
	wanted = append( wanted , "themes" )
	wanted = append( wanted , "shortcuts" )
	wanted = append( wanted , "files" )
	wanted = append( wanted , "playlists" , "songs" )
	if len( names ) != len( wanted ) { t.Fatalf( "parts %v, want %v" , names , wanted ) }
	for index := range wanted {
		if names[ index ] != wanted[ index ] { t.Fatalf( "parts %v, want %v" , names , wanted ) }
	}
	if clashes , _ := part( t , reply , "playlists" )[ "clashes" ].( []any ); clashes == nil { t.Fatalf( "clashes is not an array: %v" , reply ) }
	// The app's own come first; the one this test registers is last.
	not_copied , _ := reply[ "not_copied" ].( []any )
	if len( not_copied ) == 0 { t.Fatalf( "not_copied: %v" , reply ) }
	not_copied = not_copied[ len( not_copied ) - 1: ]
	if not_copied[ 0 ].( map[ string ]any )[ "name" ] != "games" || not_copied[ 0 ].( map[ string ]any )[ "reason" ] != "shared with other players" {
		t.Fatalf( "not_copied: %v" , reply )
	}
	// The copied song points at the copied playlist, not at Alice's.
	copied := playlistsOf( t , fixture.store , bob.ID )[ "Road trip" ]
	songs := songsOf( t , fixture.store , bob.ID )
	if copied == nil || copied.ID == road.ID || len( copied.Songs ) != 2 || len( songs ) != 1 || songs[ 0 ].PlaylistID != copied.ID {
		t.Fatalf( "playlist %+v, songs %+v" , copied , songs )
	}
	if len( playlistsOf( t , fixture.store , fixture.alice.ID ) ) != 1 || len( songsOf( t , fixture.store , fixture.alice.ID ) ) != 1 { t.Fatal( "the source changed" ) }
}

func TestTheThreeClashModes( t *testing.T ) {
	for _ , each := range []struct {
		mode    string
		copied  float64
		skipped float64
		names   []string
	}{
		{ "" , 2 , 0 , []string{ "favorites" , "Favorites (from Alice)" , "Road trip" } },
		{ "suffix" , 2 , 0 , []string{ "favorites" , "Favorites (from Alice)" , "Road trip" } },
		// A part with nothing to merge treats merge as suffix.
		{ "merge" , 2 , 0 , []string{ "favorites" , "Favorites (from Alice)" , "Road trip" } },
		{ "skip" , 1 , 1 , []string{ "favorites" , "Road trip" } },
	} {
		t.Run( "mode " + each.mode , func( t *testing.T ) {
			fixture := newAuthFixture( t )
			withTestParts( t , fixture.store )
			bob , _ := models.CreateUser( fixture.store , "Bob" , models.RoleUser )
			putPlaylist( t , fixture.store , fixture.alice.ID , "Favorites" )
			putPlaylist( t , fixture.store , fixture.alice.ID , "Road trip" )
			putPlaylist( t , fixture.store , bob.ID , "favorites" )
			body := fiber.Map{ "from_user_id": fixture.alice.ID }
			if each.mode != "" { body[ "on_name_clash" ] = each.mode }
			status , reply := send( t , fixture.signIn( t , fixture.owner.ID ) , copyPath( bob.ID ) , body )
			got := part( t , reply , "playlists" )
			clashes , _ := got[ "clashes" ].( []any )
			if status != fiber.StatusOK || got[ "copied" ] != each.copied || got[ "skipped" ] != each.skipped || got[ "merged" ] != float64( 0 ) || len( clashes ) != 1 || clashes[ 0 ] != "Favorites" {
				t.Fatalf( "%q: %d %v" , each.mode , status , got )
			}
			have := playlistsOf( t , fixture.store , bob.ID )
			for _ , name := range each.names {
				if have[ name ] == nil { t.Fatalf( "%q: no %q in %v" , each.mode , name , have ) }
			}
			if len( have ) != len( each.names ) { t.Fatalf( "%q: %d playlists, want %d: %v" , each.mode , len( have ) , len( each.names ) , have ) }
		} )
	}
}

func TestASuffixIsCutToTheLimitAndNumbered( t *testing.T ) {
	options := models.CopyOptions{ FromName: "Alice" }
	long := ""
	for len( long ) < 100 { long += "x" }
	if got := options.SuffixedName( long , 80 , nil ); len( []rune( got ) ) != 80 || got[ len( got ) - 13: ] != " (from Alice)" { t.Fatalf( "%q" , got ) }
	taken := map[ string ]bool{ "A (from Alice)": true }
	if got := options.SuffixedName( "A" , 80 , func( name string ) bool { return taken[ name ] } ); got != "A (from Alice 2)" { t.Fatalf( "%q" , got ) }
}

func TestADryRunWritesNothing( t *testing.T ) {
	fixture := newAuthFixture( t )
	withTestParts( t , fixture.store )
	bob , _ := models.CreateUser( fixture.store , "Bob" , models.RoleUser )
	putPlaylist( t , fixture.store , fixture.alice.ID , "Road trip" )
	fixture.handlers.Webhooks = webhooks.New( fixture.handlers.Instances , fixture.handlers.Settings )
	_ , hook , err := models.CreateWebhook( fixture.store , "x" , "https://a.example" , []string{ models.EventUserDataCopied } , fixture.owner.ID )
	if err != nil { t.Fatal( err ) }
	owner := fixture.signIn( t , fixture.owner.ID )
	status , reply := send( t , owner , copyPath( bob.ID ) , fiber.Map{ "from_user_id": fixture.alice.ID , "dry_run": true } )
	if status != fiber.StatusOK || reply[ "dry_run" ] != true || part( t , reply , "playlists" )[ "copied" ] != float64( 1 ) { t.Fatalf( "%d %v" , status , reply ) }
	if got := playlistsOf( t , fixture.store , bob.ID ); len( got ) != 0 { t.Fatalf( "a dry run wrote %v" , got ) }
	if rows , _ := models.ListWebhookDeliveries( fixture.store , hook.ID ); len( rows ) != 0 { t.Fatalf( "a dry run sent %v" , rows ) }
}

func TestACopySendsItsEvent( t *testing.T ) {
	fixture := newAuthFixture( t )
	withTestParts( t , fixture.store )
	bob , _ := models.CreateUser( fixture.store , "Bob" , models.RoleUser )
	putPlaylist( t , fixture.store , fixture.alice.ID , "Road trip" )
	fixture.handlers.Webhooks = webhooks.New( fixture.handlers.Instances , fixture.handlers.Settings )
	_ , hook , err := models.CreateWebhook( fixture.store , "x" , "https://a.example" , []string{ models.EventUserDataCopied } , fixture.owner.ID )
	if err != nil { t.Fatal( err ) }
	owner := fixture.signIn( t , fixture.owner.ID )
	if status , reply := send( t , owner , copyPath( bob.ID ) , fiber.Map{ "from_user_id": fixture.alice.ID } ); status != fiber.StatusOK { t.Fatalf( "%d %v" , status , reply ) }
	rows , _ := models.ListWebhookDeliveries( fixture.store , hook.ID )
	if len( rows ) != 1 || rows[ 0 ].Event != "user.data_copied" { t.Fatalf( "%v" , rows ) }
	body := map[ string ]any{}
	if err = json.Unmarshal( []byte( rows[ 0 ].Body ) , &body ); err != nil { t.Fatal( err ) }
	data , _ := body[ "data" ].( map[ string ]any )
	if data[ "from_user_id" ] != float64( fixture.alice.ID ) || data[ "to_user_id" ] != float64( bob.ID ) { t.Fatalf( "%v" , body ) }
	found := false
	for _ , each := range data[ "parts" ].( []any ) {
		row := each.( map[ string ]any )
		found = found || ( row[ "name" ] == "playlists" && row[ "copied" ] == float64( 1 ) && row[ "skipped" ] == float64( 0 ) && row[ "merged" ] == float64( 0 ) )
	}
	if found == false { t.Fatalf( "%v" , body ) }
}
