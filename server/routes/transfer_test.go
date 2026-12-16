package routes

import (
	tar "archive/tar"
	bytes "bytes"
	gzip "compress/gzip"
	json "encoding/json"
	errors "errors"
	io "io"
	http "net/http"
	strings "strings"
	testing "testing"
	time "time"

	fiber "github.com/gofiber/fiber/v3"
	bolt "go.etcd.io/bbolt"

	apidoc "ipb/server/apidoc"
	config "ipb/server/config"
	db "ipb/server/db"
	encryption "ipb/server/encryption"
	models "ipb/server/models"
	webhooks "ipb/server/webhooks"
)

// POST /api/admin/users/{user_id}/export and /import (portal contract
// capability account_transfer, spec AUTH-79..88): one account's data moved
// to another instance as a bundle, every registered part in one
// transaction. The files part, and the shared bundle vectors, are in
// transfer_files_test.go.

func exportPath( user_id uint64 ) ( path string ) {
	path = "/api/admin/users/" + idText( user_id ) + "/export"
	return
}

func importPath( user_id uint64 , query string ) ( path string ) {
	path = "/api/admin/users/" + idText( user_id ) + "/import"
	if query != "" { path += "?" + query }
	return
}

// transferCall is one request of a transfer route: a browser session with
// its csrf token, or an API key when key is set. It answers the status, the
// raw body and the body as JSON when it is JSON.
func transferCall( t *testing.T , app *fiber.App , client *browser , key string , path string , content_type string , body io.Reader , length int64 ) ( status int , raw []byte , reply map[ string ]any ) {
	t.Helper()
	request , _ := http.NewRequest( http.MethodPost , path , body )
	request.ContentLength = length
	request.Header.Set( "Content-Type" , content_type )
	if client != nil {
		request.Header.Set( "Cookie" , client.cookie )
		request.Header.Set( "X-CSRF-Token" , client.csrf( t ) )
	}
	if key != "" { request.Header.Set( "Authorization" , "Bearer " + key ) }
	response , err := app.Test( request , fiber.TestConfig{ Timeout: 20 * time.Second } )
	if err != nil { t.Fatal( err ) }
	raw , err = io.ReadAll( response.Body )
	if err != nil { t.Fatal( err ) }
	status = response.StatusCode
	if strings.HasPrefix( response.Header.Get( "Content-Type" ) , "application/json" ) { json.Unmarshal( raw , &reply ) }
	return
}

// exportBundle is user_id's bundle, asked for by client (or key).
func exportBundle( t *testing.T , app *fiber.App , client *browser , key string , user_id uint64 ) ( status int , bundle []byte , reply map[ string ]any ) {
	t.Helper()
	body := `{}`
	if client != nil { body = `{"csrf_token":"` + client.csrf( t ) + `"}` }
	request , _ := http.NewRequest( http.MethodPost , exportPath( user_id ) , strings.NewReader( body ) )
	request.Header.Set( "Content-Type" , "application/json" )
	if client != nil { request.Header.Set( "Cookie" , client.cookie ) }
	if key != "" { request.Header.Set( "Authorization" , "Bearer " + key ) }
	response , err := app.Test( request , fiber.TestConfig{ Timeout: 20 * time.Second } )
	if err != nil { t.Fatal( err ) }
	if bundle , err = io.ReadAll( response.Body ); err != nil { t.Fatal( err ) }
	status = response.StatusCode
	content_type := response.Header.Get( "Content-Type" )
	if strings.HasPrefix( content_type , "application/json" ) { json.Unmarshal( bundle , &reply ) }
	if status == fiber.StatusOK && content_type != models.TransferMediaType { t.Fatalf( "Content-Type %q" , content_type ) }
	return
}

// importBundle sends bundle to user_id's import.
func importBundle( t *testing.T , app *fiber.App , client *browser , key string , user_id uint64 , query string , bundle []byte ) ( status int , reply map[ string ]any ) {
	t.Helper()
	status , _ , reply = transferCall( t , app , client , key , importPath( user_id , query ) , models.TransferMediaType , bytes.NewReader( bundle ) , int64( len( bundle ) ) )
	return
}

// bundleEntry is one tar entry as transfer_cases.json writes it.
type bundleEntry struct {
	Path    string            `json:"path"`
	Text    *string           `json:"text"`
	JSON    json.RawMessage   `json:"json"`
	JSONL   []json.RawMessage `json:"jsonl"`
	Symlink string            `json:"symlink"`
	Dir     bool              `json:"dir"`
}

// packBundle is entries as a gzip'd tar, {{app}} as this app's slug.
func packBundle( t *testing.T , entries []bundleEntry ) ( packed []byte ) {
	t.Helper()
	var out bytes.Buffer
	zipped := gzip.NewWriter( &out )
	archive := tar.NewWriter( zipped )
	for _ , entry := range entries {
		header := &tar.Header{ Name: entry.Path , Mode: 0o600 , ModTime: time.Unix( 1765713600 , 0 ) }
		var content []byte
		switch {
		case entry.Dir:
			header.Typeflag = tar.TypeDir
		case entry.Symlink != "":
			header.Typeflag , header.Linkname = tar.TypeSymlink , entry.Symlink
		case entry.Text != nil:
			content = []byte( *entry.Text )
		case entry.JSON != nil:
			var compact bytes.Buffer
			if err := json.Compact( &compact , entry.JSON ); err != nil { t.Fatal( err ) }
			content = compact.Bytes()
		case entry.JSONL != nil:
			for _ , line := range entry.JSONL {
				var compact bytes.Buffer
				if err := json.Compact( &compact , line ); err != nil { t.Fatal( err ) }
				content = append( append( content , compact.Bytes()... ) , '\n' )
			}
		}
		content = bytes.ReplaceAll( content , []byte( "{{app}}" ) , []byte( config.AppSlug ) )
		if header.Typeflag == 0 {
			header.Typeflag = tar.TypeReg
			header.Size = int64( len( content ) )
		}
		if err := archive.WriteHeader( header ); err != nil { t.Fatal( err ) }
		if _ , err := archive.Write( content ); err != nil { t.Fatal( err ) }
	}
	if err := archive.Close(); err != nil { t.Fatal( err ) }
	if err := zipped.Close(); err != nil { t.Fatal( err ) }
	packed = out.Bytes()
	return
}

// unpackBundle is a bundle's entries in order, and each one's bytes.
func unpackBundle( t *testing.T , bundle []byte ) ( names []string , contents map[ string ][]byte ) {
	t.Helper()
	contents = map[ string ][]byte{}
	zipped , err := gzip.NewReader( bytes.NewReader( bundle ) )
	if err != nil { t.Fatalf( "not gzip: %v (%d bytes)" , err , len( bundle ) ) }
	archive := tar.NewReader( zipped )
	for {
		header , next_err := archive.Next()
		if errors.Is( next_err , io.EOF ) { break }
		if next_err != nil { t.Fatal( next_err ) }
		if header.Typeflag != tar.TypeReg { t.Fatalf( "%s is not a plain file" , header.Name ) }
		names = append( names , header.Name )
		contents[ header.Name ] , _ = io.ReadAll( archive )
	}
	return
}

// testNote is a custom part with a Copy and no Export: it stays behind.
func copyTestNotes( tx *db.Tx , from *models.User , to *models.User , ids *models.IDMap , options models.CopyOptions ) ( report models.PartReport , err error ) {
	return
}

func exportTestSongs( tx *db.Tx , user *models.User , out *models.PartWriter ) ( err error ) {
	songs := []*testSong{}
	err = tx.ForEach( "test_songs" , func() any { return &testSong{} } , func( _ []byte , item any ) bool {
		if song := item.( *testSong ); song.UserID == user.ID { songs = append( songs , song ) }
		return true
	} )
	for _ , song := range songs {
		if err == nil { err = out.Write( song ) }
	}
	return
}

// importTestSongs points each song at the playlist it arrived with, through
// the IDMap, as a custom part does.
func importTestSongs( tx *db.Tx , user *models.User , in *models.PartReader , ids *models.IDMap , options models.CopyOptions ) ( report models.PartReport , err error ) {
	song := &testSong{}
	for in.Next( song ) {
		playlist , found := ids.GetID( "playlists" , song.PlaylistID )
		if found == false {
			report.Skipped++
			continue
		}
		made := &testSong{ ID: encryption.GenerateURLToken( 12 ) , UserID: user.ID , PlaylistID: playlist }
		if err = tx.Put( "test_songs" , []byte( made.ID ) , made ); err != nil { return }
		report.Copied++
	}
	return
}

// withTransferParts makes the test's buckets in each store and registers
// its parts: playlists by the helper, songs by a Copy, Export and Import of
// their own, notes with a Copy alone (not transferable yet), and games, not
// copied.
func withTransferParts( t *testing.T , stores ...*db.Store ) {
	t.Helper()
	for _ , store := range stores {
		err := store.Update( func( tx *bolt.Tx ) ( tx_err error ) {
			for _ , name := range []string{ "test_playlists" , "test_songs" } {
				if _ , tx_err = tx.CreateBucketIfNotExists( []byte( name ) ); tx_err != nil { return }
			}
			return
		} )
		if err != nil { t.Fatal( err ) }
	}
	t.Cleanup( models.RegisterUserDataRecords( models.UserDataRecords{ Name: "playlists" , Bucket: "test_playlists" } ) )
	t.Cleanup( models.RegisterUserData( models.UserData{ Name: "songs" , Copy: copyTestSongs , Export: exportTestSongs , Import: importTestSongs } ) )
	t.Cleanup( models.RegisterUserData( models.UserData{ Name: "test_notes" , Copy: copyTestNotes } ) )
	t.Cleanup( models.RegisterUserDataNotCopied( "test_games" , "shared with other players" ) )
}

// testBoard is a record shared inside one instance but owned by one person
// (AUTH-87): never copied, so copying hands out no second owner, but moved
// with its owner.
type testBoard struct {
	ID     string `json:"id"`
	UserID uint64 `json:"user_id"`
	Name   string `json:"name"`
}

const testBoardsReason = "shared with the people it is shared with"

func exportTestBoards( tx *db.Tx , user *models.User , out *models.PartWriter ) ( err error ) {
	boards := []*testBoard{}
	err = tx.ForEach( "test_boards" , func() any { return &testBoard{} } , func( _ []byte , item any ) bool {
		if board := item.( *testBoard ); board.UserID == user.ID { boards = append( boards , board ) }
		return true
	} )
	for _ , board := range boards {
		if err == nil { err = out.Write( board ) }
	}
	return
}

func importTestBoards( tx *db.Tx , user *models.User , in *models.PartReader , ids *models.IDMap , options models.CopyOptions ) ( report models.PartReport , err error ) {
	board := &testBoard{}
	for in.Next( board ) {
		made := &testBoard{ ID: encryption.GenerateURLToken( 12 ) , UserID: user.ID , Name: board.Name }
		if err = tx.Put( "test_boards" , []byte( made.ID ) , made ); err != nil { return }
		report.Copied++
	}
	return
}

// withTestBoards registers the boards part, not copied but with an Export
// and an Import, in each store.
func withTestBoards( t *testing.T , stores ...*db.Store ) {
	t.Helper()
	for _ , store := range stores {
		err := store.Update( func( tx *bolt.Tx ) ( tx_err error ) {
			_ , tx_err = tx.CreateBucketIfNotExists( []byte( "test_boards" ) )
			return
		} )
		if err != nil { t.Fatal( err ) }
	}
	t.Cleanup( models.RegisterUserData( models.UserData{ Name: "test_boards" , NotCopied: testBoardsReason , Export: exportTestBoards , Import: importTestBoards } ) )
}

func putBoard( t *testing.T , store *db.Store , user_id uint64 , name string ) {
	t.Helper()
	board := &testBoard{ ID: encryption.GenerateURLToken( 12 ) , UserID: user_id , Name: name }
	if err := store.Put( "test_boards" , []byte( board.ID ) , board ); err != nil { t.Fatal( err ) }
}

func boardsOf( t *testing.T , store *db.Store , user_id uint64 ) ( names []string ) {
	t.Helper()
	names = []string{}
	err := store.ForEach( "test_boards" , func() any { return &testBoard{} } , func( _ []byte , item any ) bool {
		if board := item.( *testBoard ); board.UserID == user_id { names = append( names , board.Name ) }
		return true
	} )
	if err != nil { t.Fatal( err ) }
	return
}

func putSong( t *testing.T , store *db.Store , user_id uint64 , playlist_id uint64 ) {
	t.Helper()
	err := store.Write( func( tx *db.Tx ) ( tx_err error ) {
		id := encryption.GenerateURLToken( 12 )
		tx_err = tx.Put( "test_songs" , []byte( id ) , &testSong{ ID: id , UserID: user_id , PlaylistID: playlist_id } )
		return
	} )
	if err != nil { t.Fatal( err ) }
}

// notTransferred is a reply's or manifest's not_transferred, name to reason.
func notTransferred( t *testing.T , list any ) ( reasons map[ string ]string ) {
	t.Helper()
	reasons = map[ string ]string{}
	rows , ok := list.( []any )
	if ok == false { t.Fatalf( "not_transferred is not an array: %v" , list ) }
	for _ , each := range rows {
		row := each.( map[ string ]any )
		reasons[ row[ "name" ].( string ) ] , _ = row[ "reason" ].( string )
	}
	return
}

func TestTransferRefusesWhatTheContractSays( t *testing.T ) {
	fixture := newAuthFixture( t )
	bob , _ := models.CreateUser( fixture.store , "Bob" , models.RoleUser )
	peer , _ := models.CreateUser( fixture.store , "Pia" , models.RoleAdmin )
	other , _ := models.CreateUser( fixture.store , "Oli" , models.RoleAdmin )
	owner := fixture.signIn( t , fixture.owner.ID )
	_ , good , _ := exportBundle( t , fixture.app , owner , "" , bob.ID )
	for _ , each := range []struct {
		user   uint64
		query  string
		status int
		code   string
	}{
		{ 9999 , "" , fiber.StatusNotFound , apidoc.CodeNotFound },
		// The account's refusals come before the query's.
		{ 9999 , "on_name_clash=replace" , fiber.StatusNotFound , apidoc.CodeNotFound },
		{ fixture.owner.ID , "" , fiber.StatusConflict , apidoc.CodeConflict },
		{ fixture.owner.ID , "dry_run=maybe" , fiber.StatusConflict , apidoc.CodeConflict },
		{ bob.ID , "on_name_clash=replace" , fiber.StatusBadRequest , apidoc.CodeInvalid },
		{ bob.ID , "dry_run=maybe" , fiber.StatusBadRequest , apidoc.CodeInvalid },
	} {
		status , reply := importBundle( t , fixture.app , owner , "" , each.user , each.query , good )
		if status != each.status || reply[ "code" ] != each.code { t.Errorf( "import %d?%s: %d %v, want %d %s" , each.user , each.query , status , reply , each.status , each.code ) }
	}
	for _ , each := range []struct {
		user   uint64
		status int
		code   string
	}{
		{ 9999 , fiber.StatusNotFound , apidoc.CodeNotFound },
		{ fixture.owner.ID , fiber.StatusConflict , apidoc.CodeConflict },
	} {
		status , _ , reply := exportBundle( t , fixture.app , owner , "" , each.user )
		if status != each.status || reply[ "code" ] != each.code { t.Errorf( "export %d: %d %v, want %d %s" , each.user , status , reply , each.status , each.code ) }
	}
	// Only the owner acts on another admin.
	admin := fixture.signIn( t , peer.ID )
	if status , _ , reply := exportBundle( t , fixture.app , admin , "" , other.ID ); status != fiber.StatusForbidden || reply[ "code" ] != apidoc.CodeOwnerRequired { t.Errorf( "export: %d %v" , status , reply ) }
	if status , reply := importBundle( t , fixture.app , admin , "" , other.ID , "" , good ); status != fiber.StatusForbidden || reply[ "code" ] != apidoc.CodeOwnerRequired { t.Errorf( "import: %d %v" , status , reply ) }
	if status , _ , _ := exportBundle( t , fixture.app , owner , "" , other.ID ); status != fiber.StatusOK { t.Errorf( "the owner: %d" , status ) }
	// An ordinary account is no admin.
	alice := fixture.signIn( t , fixture.alice.ID )
	if status , _ , reply := exportBundle( t , fixture.app , alice , "" , bob.ID ); status != fiber.StatusForbidden || reply[ "code" ] != apidoc.CodeNotAdmin { t.Errorf( "a user: %d %v" , status , reply ) }
	if status , reply := importBundle( t , fixture.app , alice , "" , bob.ID , "" , good ); status != fiber.StatusForbidden || reply[ "code" ] != apidoc.CodeNotAdmin { t.Errorf( "a user: %d %v" , status , reply ) }
	// What is not a bundle.
	if status , reply := importBundle( t , fixture.app , owner , "" , bob.ID , "" , []byte( "not a bundle" ) ); status != fiber.StatusBadRequest || reply[ "code" ] != apidoc.CodeBadBundle { t.Errorf( "junk: %d %v" , status , reply ) }
	// The portal's service account: it may move accounts, and is never moved.
	credential , _ , portal , err := models.ConnectPortal( fixture.store , fixture.owner.ID , models.DefaultPortalName , 24 * time.Hour )
	if err != nil { t.Fatal( err ) }
	status , bundle , _ := exportBundle( t , fixture.app , nil , credential , fixture.alice.ID )
	if status != fiber.StatusOK { t.Fatalf( "the portal's key: %d" , status ) }
	if status , reply := importBundle( t , fixture.app , nil , credential , bob.ID , "" , bundle ); status != fiber.StatusOK { t.Fatalf( "the portal's key: %d %v" , status , reply ) }
	if status , _ , reply := exportBundle( t , fixture.app , nil , credential , portal.ID ); status != fiber.StatusConflict || reply[ "code" ] != apidoc.CodeConflict { t.Fatalf( "a service account: %d %v" , status , reply ) }
	if status , reply := importBundle( t , fixture.app , nil , credential , portal.ID , "" , bundle ); status != fiber.StatusConflict { t.Fatalf( "a service account: %d %v" , status , reply ) }
}

// The round trip between two instances of one server: records and the
// references between parts arrive with new ids, and the source is untouched.
func TestAnAccountMovesToAnotherInstance( t *testing.T ) {
	fixture := newAuthFixture( t )
	_ , other_store , _ := secondInstance( t , fixture )
	withTransferParts( t , fixture.store , other_store )
	road := putPlaylist( t , fixture.store , fixture.alice.ID , "Road trip" )
	putPlaylist( t , fixture.store , fixture.alice.ID , "Favorites" )
	putSong( t , fixture.store , fixture.alice.ID , road.ID )
	if err := models.SetShortcuts( fixture.store , fixture.alice.ID , map[ string ]string{ "search": "Mod+K" } ); err != nil { t.Fatal( err ) }
	if err := models.SetUserThemes( fixture.store , fixture.alice.ID , []models.Theme{ { ID: "mine" , Name: "Mine" , Mode: "dark" , Accent: "#336699" , Second: "#993366" } } , 3 , "mine" ); err != nil { t.Fatal( err ) }
	// The other instance already counts playlists, so the new ids differ.
	other_owner_id , err := models.OwnerID( other_store )
	if err != nil { t.Fatal( err ) }
	cyd , _ := models.CreateUser( other_store , "Cyd" , models.RoleUser )
	putPlaylist( t , other_store , cyd.ID , "Cyd's" )
	arrival , _ := models.CreateUser( other_store , "Alice" , models.RoleUser )

	status , bundle , reply := exportBundle( t , fixture.app , fixture.signIn( t , fixture.owner.ID ) , "" , fixture.alice.ID )
	if status != fiber.StatusOK { t.Fatalf( "%d %v" , status , reply ) }
	names , contents := unpackBundle( t , bundle )
	if len( names ) == 0 || names[ 0 ] != "manifest.json" { t.Fatalf( "entries %v" , names ) }
	manifest := map[ string ]any{}
	if err = json.Unmarshal( contents[ "manifest.json" ] , &manifest ); err != nil { t.Fatal( err ) }
	account , _ := manifest[ "account" ].( map[ string ]any )
	if manifest[ "format" ] != float64( 1 ) || manifest[ "app" ] != config.AppSlug || account[ "display_name" ] != "Alice" || account[ "role" ] != "user" { t.Fatalf( "%v" , manifest ) }
	if _ , has := account[ "expires_at" ]; has == false { t.Fatalf( "expires_at is left out: %v" , account ) }
	listed := map[ string ]float64{}
	for _ , each := range manifest[ "parts" ].( []any ) { listed[ each.( map[ string ]any )[ "name" ].( string ) ] = each.( map[ string ]any )[ "records" ].( float64 ) }
	if listed[ "playlists" ] != 2 || listed[ "songs" ] != 1 { t.Fatalf( "parts %v" , listed ) }
	if bytes.Count( contents[ "parts/playlists.jsonl" ] , []byte( "\n" ) ) != 2 { t.Fatalf( "%s" , contents[ "parts/playlists.jsonl" ] ) }
	left := notTransferred( t , manifest[ "not_transferred" ] )
	if left[ "test_notes" ] != models.NotTransferableYet || left[ "test_games" ] != "shared with other players" { t.Fatalf( "not_transferred %v" , left ) }

	other_seat := signInTo( t , fixture , other_store , other_owner_id )
	status , reply = importBundle( t , fixture.app , other_seat , "" , arrival.ID , "" , bundle )
	if status != fiber.StatusOK || reply[ "dry_run" ] != false { t.Fatalf( "%d %v" , status , reply ) }
	if got := part( t , reply , "playlists" ); got[ "imported" ] != float64( 2 ) || got[ "skipped" ] != float64( 0 ) { t.Fatalf( "%v" , reply ) }
	if got := part( t , reply , "songs" ); got[ "imported" ] != float64( 1 ) { t.Fatalf( "%v" , reply ) }
	if after := notTransferred( t , reply[ "not_transferred" ] ); len( after ) != len( left ) || after[ "test_notes" ] != left[ "test_notes" ] || after[ "test_games" ] != left[ "test_games" ] { t.Fatalf( "the import and the manifest disagree: %v %v" , after , left ) }
	order := []string{}
	for _ , each := range reply[ "parts" ].( []any ) { order = append( order , each.( map[ string ]any )[ "name" ].( string ) ) }
	wanted := []string{}
	wanted = append( wanted , "themes" )
	wanted = append( wanted , "shortcuts" )
	wanted = append( wanted , "files" )
	wanted = append( wanted , "playlists" , "songs" )
	if strings.Join( order , "," ) != strings.Join( wanted , "," ) { t.Fatalf( "parts %v, want %v" , order , wanted ) }

	moved := playlistsOf( t , other_store , arrival.ID )
	songs := songsOf( t , other_store , arrival.ID )
	if moved[ "Road trip" ] == nil || moved[ "Favorites" ] == nil || moved[ "Road trip" ].ID == road.ID || len( moved[ "Road trip" ].Songs ) != 2 { t.Fatalf( "playlists %v" , moved ) }
	if len( songs ) != 1 || songs[ 0 ].PlaylistID != moved[ "Road trip" ].ID { t.Fatalf( "songs %+v, Road trip %+v" , songs , moved[ "Road trip" ] ) }
	stored , _ := models.GetUser( other_store , arrival.ID )
	if stored.Shortcuts[ "search" ] != "Mod+K" { t.Fatalf( "shortcuts %v" , stored.Shortcuts ) }
	if len( stored.Themes ) != 1 || stored.ThemeID != "mine" || stored.ThemesBuiltIns != 3 { t.Fatalf( "themes %+v" , stored ) }
	// Nothing changed at the source.
	if len( playlistsOf( t , fixture.store , fixture.alice.ID ) ) != 2 || len( songsOf( t , fixture.store , fixture.alice.ID ) ) != 1 { t.Fatal( "the source changed" ) }
	if _ , err = models.GetUser( fixture.store , fixture.alice.ID ); err != nil { t.Fatal( "the source account is gone" ) }
}

func TestAnImportIsAllOrNothing( t *testing.T ) {
	fixture := newAuthFixture( t )
	withTransferParts( t , fixture.store )
	bob , _ := models.CreateUser( fixture.store , "Bob" , models.RoleUser )
	putPlaylist( t , fixture.store , fixture.alice.ID , "Road trip" )
	if err := models.SetShortcuts( fixture.store , fixture.alice.ID , map[ string ]string{ "search": "Mod+K" } ); err != nil { t.Fatal( err ) }
	remove := models.RegisterUserData( models.UserData{ Name: "broken" , Copy: copyTestNotes ,
		Export: func( tx *db.Tx , user *models.User , out *models.PartWriter ) error { return out.Write( map[ string ]any{ "id": 1 } ) } ,
		Import: func( *db.Tx , *models.User , *models.PartReader , *models.IDMap , models.CopyOptions ) ( models.PartReport , error ) {
			return models.PartReport{} , errors.New( "broken on purpose" )
		} } )
	owner := fixture.signIn( t , fixture.owner.ID )
	_ , bundle , _ := exportBundle( t , fixture.app , owner , "" , fixture.alice.ID )
	if status , reply := importBundle( t , fixture.app , owner , "" , bob.ID , "" , bundle ); status != fiber.StatusInternalServerError { t.Fatalf( "%d %v" , status , reply ) }
	if got := playlistsOf( t , fixture.store , bob.ID ); len( got ) != 0 { t.Fatalf( "a failed import left %v" , got ) }
	stored , _ := models.GetUser( fixture.store , bob.ID )
	if len( stored.Shortcuts ) != 0 { t.Fatalf( "a failed import left shortcuts: %v" , stored.Shortcuts ) }
	// A record a part cannot take refuses the bundle, and keeps nothing.
	remove()
	t.Cleanup( models.RegisterUserData( models.UserData{ Name: "broken" , Copy: copyTestNotes ,
		Export: func( tx *db.Tx , user *models.User , out *models.PartWriter ) error { return out.Write( map[ string ]any{ "id": 1 } ) } ,
		Import: func( tx *db.Tx , user *models.User , in *models.PartReader , ids *models.IDMap , options models.CopyOptions ) ( report models.PartReport , err error ) {
			for in.Next( &map[ string ]any{} ) {}
			err = models.BadBundle( "a broken record" )
			return
		} } ) )
	if status , reply := importBundle( t , fixture.app , owner , "" , bob.ID , "" , bundle ); status != fiber.StatusBadRequest || reply[ "code" ] != apidoc.CodeBadBundle { t.Fatalf( "%d %v" , status , reply ) }
	if got := playlistsOf( t , fixture.store , bob.ID ); len( got ) != 0 { t.Fatalf( "a refused import left %v" , got ) }
}

func TestTheThreeClashModesOnImport( t *testing.T ) {
	for _ , each := range []struct {
		mode     string
		imported float64
		skipped  float64
		names    []string
	}{
		{ "" , 2 , 0 , []string{ "favorites" , "Favorites (from Alice)" , "Road trip" } },
		{ "suffix" , 2 , 0 , []string{ "favorites" , "Favorites (from Alice)" , "Road trip" } },
		// A part with nothing to merge treats merge as suffix.
		{ "merge" , 2 , 0 , []string{ "favorites" , "Favorites (from Alice)" , "Road trip" } },
		{ "skip" , 1 , 1 , []string{ "favorites" , "Road trip" } },
	} {
		t.Run( "mode " + each.mode , func( t *testing.T ) {
			fixture := newAuthFixture( t )
			withTransferParts( t , fixture.store )
			bob , _ := models.CreateUser( fixture.store , "Bob" , models.RoleUser )
			putPlaylist( t , fixture.store , fixture.alice.ID , "Favorites" )
			putPlaylist( t , fixture.store , fixture.alice.ID , "Road trip" )
			putPlaylist( t , fixture.store , bob.ID , "favorites" )
			owner := fixture.signIn( t , fixture.owner.ID )
			_ , bundle , _ := exportBundle( t , fixture.app , owner , "" , fixture.alice.ID )
			query := ""
			if each.mode != "" { query = "on_name_clash=" + each.mode }
			status , reply := importBundle( t , fixture.app , owner , "" , bob.ID , query , bundle )
			got := part( t , reply , "playlists" )
			clashes , _ := got[ "clashes" ].( []any )
			if status != fiber.StatusOK || got[ "imported" ] != each.imported || got[ "skipped" ] != each.skipped || got[ "merged" ] != float64( 0 ) || len( clashes ) != 1 || clashes[ 0 ] != "Favorites" {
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

func TestADryRunImportWritesNothing( t *testing.T ) {
	fixture := newAuthFixture( t )
	withTransferParts( t , fixture.store )
	bob , _ := models.CreateUser( fixture.store , "Bob" , models.RoleUser )
	road := putPlaylist( t , fixture.store , fixture.alice.ID , "Road trip" )
	putSong( t , fixture.store , fixture.alice.ID , road.ID )
	if err := models.SetShortcuts( fixture.store , fixture.alice.ID , map[ string ]string{ "search": "Mod+K" } ); err != nil { t.Fatal( err ) }
	fixture.handlers.Webhooks = webhooks.New( fixture.handlers.Instances , fixture.handlers.Settings )
	_ , hook , err := models.CreateWebhook( fixture.store , "x" , "https://a.example" , []string{ models.EventUserImported } , fixture.owner.ID )
	if err != nil { t.Fatal( err ) }
	owner := fixture.signIn( t , fixture.owner.ID )
	_ , bundle , _ := exportBundle( t , fixture.app , owner , "" , fixture.alice.ID )
	status , reply := importBundle( t , fixture.app , owner , "" , bob.ID , "dry_run=true" , bundle )
	if status != fiber.StatusOK || reply[ "dry_run" ] != true || part( t , reply , "playlists" )[ "imported" ] != float64( 1 ) || part( t , reply , "songs" )[ "imported" ] != float64( 1 ) { t.Fatalf( "%d %v" , status , reply ) }
	if got := playlistsOf( t , fixture.store , bob.ID ); len( got ) != 0 { t.Fatalf( "a dry run wrote %v" , got ) }
	if got := songsOf( t , fixture.store , bob.ID ); len( got ) != 0 { t.Fatalf( "a dry run wrote %v" , got ) }
	stored , _ := models.GetUser( fixture.store , bob.ID )
	if len( stored.Shortcuts ) != 0 { t.Fatalf( "a dry run wrote shortcuts: %v" , stored.Shortcuts ) }
	if rows , _ := models.ListWebhookDeliveries( fixture.store , hook.ID ); len( rows ) != 0 { t.Fatalf( "a dry run sent %v" , rows ) }
}

// transfer.max_bytes holds a bundle as sent and as unpacked: a small one
// that unpacks huge (a gzip bomb) is refused as surely as a big one.
func TestABundleIsHeldToTheCap( t *testing.T ) {
	fixture := newAuthFixture( t )
	withTransferParts( t , fixture.store )
	bob , _ := models.CreateUser( fixture.store , "Bob" , models.RoleUser )
	fixture.cfg.Transfer.MaxBytes = 64 << 10
	owner := fixture.signIn( t , fixture.owner.ID )
	manifest := func( records int ) ( entry bundleEntry ) {
		entry = bundleEntry{ Path: "manifest.json" , JSON: json.RawMessage( `{"format":1,"app":"{{app}}","exported_at":"2026-12-14T12:00:00Z","account":{"id":7,"display_name":"Dad","role":"user","expires_at":null},"parts":[{"name":"playlists","records":` + idText( uint64( records ) ) + `}],"not_transferred":[]}` ) }
		return
	}
	// The same record, over and over: a few KiB sent, far more unpacked.
	lines := []json.RawMessage{}
	for len( lines ) < 3000 { lines = append( lines , json.RawMessage( `{"id":1,"user_id":7,"name":"the same name, again and again"}` ) ) }
	bomb := packBundle( t , []bundleEntry{ manifest( len( lines ) ) , { Path: "parts/playlists.jsonl" , JSONL: lines } } )
	if len( bomb ) >= 64 << 10 { t.Fatalf( "the bomb is %d bytes sent" , len( bomb ) ) }
	if status , reply := importBundle( t , fixture.app , owner , "" , bob.ID , "" , bomb ); status != fiber.StatusRequestEntityTooLarge || reply[ "code" ] != apidoc.CodeTooLarge { t.Fatalf( "a gzip bomb: %d %v" , status , reply ) }
	if got := playlistsOf( t , fixture.store , bob.ID ); len( got ) != 0 { t.Fatalf( "a refused import left %d playlists" , len( got ) ) }
	// Too large as sent: by its length, and by what arrives when it gives
	// none.
	noise := encryption.GenerateURLToken( 72 << 10 )
	big := packBundle( t , []bundleEntry{ manifest( 1 ) , { Path: "parts/playlists.jsonl" , JSONL: []json.RawMessage{ json.RawMessage( `{"id":1,"user_id":7,"name":"` + noise + `"}` ) } } } )
	if len( big ) <= 64 << 10 { t.Fatalf( "the big bundle is only %d bytes" , len( big ) ) }
	if status , reply := importBundle( t , fixture.app , owner , "" , bob.ID , "" , big ); status != fiber.StatusRequestEntityTooLarge || reply[ "code" ] != apidoc.CodeTooLarge { t.Fatalf( "by its length: %d %v" , status , reply ) }
	_ , err := models.ImportUserData( fixture.store , bob.ID , fixture.owner.ID , io.MultiReader( bytes.NewReader( big ) ) , models.TransferImportOptions{ MaxBytes: 64 << 10 , Room: -1 } )
	if errors.Is( err , models.ErrTransferTooLarge ) == false { t.Fatalf( "a body that gives no length: %v" , err ) }
	// Under the cap, the same bundle imports.
	fixture.cfg.Transfer.MaxBytes = 4 << 20
	if status , reply := importBundle( t , fixture.app , owner , "" , bob.ID , "" , bomb ); status != fiber.StatusOK || part( t , reply , "playlists" )[ "imported" ] != float64( len( lines ) ) { t.Fatalf( "under the cap: %d %v" , status , reply ) }
}

func TestATransferSendsItsEvents( t *testing.T ) {
	fixture := newAuthFixture( t )
	withTransferParts( t , fixture.store )
	bob , _ := models.CreateUser( fixture.store , "Bob" , models.RoleUser )
	putPlaylist( t , fixture.store , fixture.alice.ID , "Road trip" )
	fixture.handlers.Webhooks = webhooks.New( fixture.handlers.Instances , fixture.handlers.Settings )
	_ , hook , err := models.CreateWebhook( fixture.store , "x" , "https://a.example" , []string{ models.EventUserExported , models.EventUserImported } , fixture.owner.ID )
	if err != nil { t.Fatal( err ) }
	owner := fixture.signIn( t , fixture.owner.ID )
	_ , bundle , _ := exportBundle( t , fixture.app , owner , "" , fixture.alice.ID )
	if status , reply := importBundle( t , fixture.app , owner , "" , bob.ID , "" , bundle ); status != fiber.StatusOK { t.Fatalf( "%d %v" , status , reply ) }
	rows , _ := models.ListWebhookDeliveries( fixture.store , hook.ID )
	events := map[ string ]map[ string ]any{}
	for _ , row := range rows {
		body := map[ string ]any{}
		if err = json.Unmarshal( []byte( row.Body ) , &body ); err != nil { t.Fatal( err ) }
		events[ row.Event ] , _ = body[ "data" ].( map[ string ]any )
	}
	if len( rows ) != 2 || events[ "user.exported" ] == nil || events[ "user.imported" ] == nil { t.Fatalf( "%v" , rows ) }
	out , in := events[ "user.exported" ] , events[ "user.imported" ]
	if out[ "user_id" ] != float64( fixture.alice.ID ) || in[ "user_id" ] != float64( bob.ID ) || in[ "from_display_name" ] != "Alice" { t.Fatalf( "%v %v" , out , in ) }
	found := false
	for _ , each := range out[ "parts" ].( []any ) {
		row := each.( map[ string ]any )
		found = found || ( row[ "name" ] == "playlists" && row[ "records" ] == float64( 1 ) )
	}
	if found == false { t.Fatalf( "%v" , out ) }
	found = false
	for _ , each := range in[ "parts" ].( []any ) {
		row := each.( map[ string ]any )
		found = found || ( row[ "name" ] == "playlists" && row[ "imported" ] == float64( 1 ) && row[ "merged" ] == float64( 0 ) && row[ "skipped" ] == float64( 0 ) )
	}
	if found == false { t.Fatalf( "%v" , in ) }
}

// HTTP-28: account_transfer, and last account_move (INST-46).
func TestMeListsAccountTransferThenMoveLast( t *testing.T ) {
	fixture := newAuthFixture( t )
	_ , me := fixture.signIn( t , fixture.owner.ID ).do( t , http.MethodGet , "/api/me" , nil )
	listed , _ := me[ "capabilities" ].( []any )
	if len( listed ) < 2 || listed[ len( listed ) - 2 ] != "account_transfer" || listed[ len( listed ) - 1 ] != "account_move" { t.Fatalf( "%v" , listed ) }
}

// AUTH-87: a part registered as not copied that has an Export and an Import
// moves with its records, and is still never copied or mirrored.
func TestAPartNotCopiedStillMoves( t *testing.T ) {
	fixture := newAuthFixture( t )
	withTransferParts( t , fixture.store )
	withTestBoards( t , fixture.store )
	bob , _ := models.CreateUser( fixture.store , "Bob" , models.RoleUser )
	carl , _ := models.CreateUser( fixture.store , "Carl" , models.RoleUser )
	dana , _ := models.CreateUser( fixture.store , "Dana" , models.RoleUser )
	putBoard( t , fixture.store , fixture.alice.ID , "Chores" )
	putBoard( t , fixture.store , fixture.alice.ID , "Holidays" )
	owner := fixture.signIn( t , fixture.owner.ID )

	_ , bundle , _ := exportBundle( t , fixture.app , owner , "" , fixture.alice.ID )
	names , contents := unpackBundle( t , bundle )
	if bytes.Count( contents[ "parts/test_boards.jsonl" ] , []byte( "\n" ) ) != 2 { t.Fatalf( "%v" , names ) }
	manifest := map[ string ]any{}
	if err := json.Unmarshal( contents[ "manifest.json" ] , &manifest ); err != nil { t.Fatal( err ) }
	if _ , left := notTransferred( t , manifest[ "not_transferred" ] )[ "test_boards" ]; left { t.Fatalf( "boards left behind: %v" , manifest ) }
	status , reply := importBundle( t , fixture.app , owner , "" , bob.ID , "" , bundle )
	if status != fiber.StatusOK || part( t , reply , "test_boards" )[ "imported" ] != float64( 2 ) { t.Fatalf( "%d %v" , status , reply ) }
	if _ , left := notTransferred( t , reply[ "not_transferred" ] )[ "test_boards" ]; left { t.Fatalf( "%v" , reply ) }
	if got := boardsOf( t , fixture.store , bob.ID ); len( got ) != 2 { t.Fatalf( "boards %v" , got ) }

	// The copy leaves it behind, with its reason.
	status , reply = send( t , owner , copyPath( carl.ID ) , fiber.Map{ "from_user_id": fixture.alice.ID } )
	if status != fiber.StatusOK { t.Fatalf( "%d %v" , status , reply ) }
	not_copied := map[ string ]string{}
	for _ , each := range reply[ "not_copied" ].( []any ) {
		row := each.( map[ string ]any )
		not_copied[ row[ "name" ].( string ) ] = row[ "reason" ].( string )
	}
	if not_copied[ "test_boards" ] != testBoardsReason { t.Fatalf( "not_copied %v" , not_copied ) }
	for _ , row := range reply[ "parts" ].( []any ) {
		if row.( map[ string ]any )[ "name" ] == "test_boards" { t.Fatalf( "boards copied: %v" , reply ) }
	}
	if got := boardsOf( t , fixture.store , carl.ID ); len( got ) != 0 { t.Fatalf( "the copy made boards: %v" , got ) }

	// A mirror leaves it out.
	mirror := makeMirror( t , owner , fiber.Map{ "from_user_id": fixture.alice.ID , "to_user_id": dana.ID } )
	not_mirrored := map[ string ]string{}
	for _ , each := range mirror[ "not_mirrored" ].( []any ) {
		row := each.( map[ string ]any )
		not_mirrored[ row[ "name" ].( string ) ] = row[ "reason" ].( string )
	}
	if not_mirrored[ "test_boards" ] != testBoardsReason { t.Fatalf( "not_mirrored %v" , not_mirrored ) }
	syncNow( t , owner , mirror )
	if got := boardsOf( t , fixture.store , dana.ID ); len( got ) != 0 { t.Fatalf( "the mirror made boards: %v" , got ) }
}

// deletedEvents is each user.deleted delivery's data, by account.
func deletedEvents( t *testing.T , store *db.Store , webhook_id string ) ( events map[ uint64 ]map[ string ]any ) {
	t.Helper()
	events = map[ uint64 ]map[ string ]any{}
	rows , err := models.ListWebhookDeliveries( store , webhook_id )
	if err != nil { t.Fatal( err ) }
	for _ , row := range rows {
		if row.Event != models.EventUserDeleted { continue }
		body := map[ string ]any{}
		if err = json.Unmarshal( []byte( row.Body ) , &body ); err != nil { t.Fatal( err ) }
		data , _ := body[ "data" ].( map[ string ]any )
		events[ uint64( data[ "user_id" ].( float64 ) ) ] = data
	}
	return
}

// AUTH-89: a delete with moved: true runs each part's Left in its own
// transaction, so what the account took along goes from here; a plain
// delete is as it was (AUTH-24).
func TestADeleteOfAnAccountThatMovedRemovesWhatItTook( t *testing.T ) {
	fixture := newAuthFixture( t )
	withTransferParts( t , fixture.store )
	left := map[ uint64 ]bool{}
	t.Cleanup( models.RegisterUserData( models.UserData{ Name: "tracked" , Copy: copyTestNotes ,
		Left: func( tx *db.Tx , user *models.User ) error { left[ user.ID ] = true; return nil } } ) )
	bob , _ := models.CreateUser( fixture.store , "Bob" , models.RoleUser )
	carl , _ := models.CreateUser( fixture.store , "Carl" , models.RoleUser )
	dana , _ := models.CreateUser( fixture.store , "Dana" , models.RoleUser )
	eve , _ := models.CreateUser( fixture.store , "Eve" , models.RoleUser )
	for _ , user := range []*models.User{ fixture.alice , bob , carl , dana , eve } { putPlaylist( t , fixture.store , user.ID , "Road trip" ) }
	putPlaylist( t , fixture.store , fixture.alice.ID , "Favorites" )
	if err := models.SetShortcuts( fixture.store , fixture.alice.ID , map[ string ]string{ "search": "Mod+K" } ); err != nil { t.Fatal( err ) }
	fixture.handlers.Webhooks = webhooks.New( fixture.handlers.Instances , fixture.handlers.Settings )
	_ , hook , err := models.CreateWebhook( fixture.store , "x" , "https://a.example" , []string{ models.EventUserDeleted } , fixture.owner.ID )
	if err != nil { t.Fatal( err ) }
	owner := fixture.signIn( t , fixture.owner.ID )

	if status , reply := send( t , owner , "/api/admin/users/" + idText( fixture.alice.ID ) + "/delete" , fiber.Map{ "moved": true } ); status != fiber.StatusOK { t.Fatalf( "%d %v" , status , reply ) }
	if got := playlistsOf( t , fixture.store , fixture.alice.ID ); len( got ) != 0 { t.Fatalf( "a moved delete left %v" , got ) }
	if left[ fixture.alice.ID ] == false { t.Fatal( "the custom part's Left was not called" ) }
	if status , reply := send( t , owner , "/api/admin/users/" + idText( bob.ID ) + "/delete" , fiber.Map{} ); status != fiber.StatusOK { t.Fatalf( "%d %v" , status , reply ) }
	if got := playlistsOf( t , fixture.store , bob.ID ); len( got ) != 1 || left[ bob.ID ] { t.Fatalf( "a plain delete changed: %v %v" , got , left ) }
	// Bulk: moved per item.
	status , reply := send( t , owner , "/api/bulk/admin/users/delete" , fiber.Map{ "items": []fiber.Map{ { "user_id": carl.ID , "moved": true } , { "user_id": dana.ID } } } )
	if status != fiber.StatusOK { t.Fatalf( "%d %v" , status , reply ) }
	if len( playlistsOf( t , fixture.store , carl.ID ) ) != 0 || len( playlistsOf( t , fixture.store , dana.ID ) ) != 1 || left[ carl.ID ] == false || left[ dana.ID ] { t.Fatalf( "bulk: %v" , left ) }
	// Others' records stay.
	if len( playlistsOf( t , fixture.store , eve.ID ) ) != 1 { t.Fatal( "someone else's records went" ) }
	// A Left that fails keeps the account and everything of it.
	t.Cleanup( models.RegisterUserData( models.UserData{ Name: "stubborn" , NotCopied: "test" ,
		Left: func( *db.Tx , *models.User ) error { return errors.New( "stubborn on purpose" ) } } ) )
	if status , _ := send( t , owner , "/api/admin/users/" + idText( eve.ID ) + "/delete" , fiber.Map{ "moved": true } ); status != fiber.StatusInternalServerError { t.Fatalf( "%d" , status ) }
	if _ , err := models.GetUser( fixture.store , eve.ID ); err != nil || len( playlistsOf( t , fixture.store , eve.ID ) ) != 1 { t.Fatal( "a failed moved delete removed something" ) }
	events := deletedEvents( t , fixture.store , hook.ID )
	if events[ fixture.alice.ID ][ "moved" ] != true || events[ carl.ID ][ "moved" ] != true { t.Fatalf( "%v" , events ) }
	if _ , has := events[ bob.ID ][ "moved" ]; has || events[ bob.ID ] == nil { t.Fatalf( "%v" , events ) }
}
