package routes

import (
	bytes "bytes"
	json "encoding/json"
	errors "errors"
	http "net/http"
	os "os"
	strings "strings"
	testing "testing"

	fiber "github.com/gofiber/fiber/v3"

	apidoc "ipb/server/apidoc"
	db "ipb/server/db"
	instances "ipb/server/instances"
	models "ipb/server/models"
)

// The files part of a move (models/transfer_files.go, spec FILE-33), and the
// bundle vectors both templates read the same way
// (models/testdata/transfer_cases.json, 13-conformance.md).

// transferCases is the shared file.
type transferCases struct {
	Valid struct {
		Name    string        `json:"name"`
		Entries []bundleEntry `json:"entries"`
		Expect  struct {
			Status int `json:"status"`
			Part   struct {
				Name     string `json:"name"`
				Imported int    `json:"imported"`
				Merged   int    `json:"merged"`
				Skipped  int    `json:"skipped"`
			} `json:"part"`
			Files []struct {
				Name      string `json:"name"`
				Type      string `json:"type"`
				Size      int64  `json:"size"`
				Content   string `json:"content"`
				CreatedAt string `json:"created_at"`
			} `json:"files"`
		} `json:"expect"`
	} `json:"valid"`
	Refused []struct {
		Name    string        `json:"name"`
		RawText *string       `json:"raw_text"`
		Entries []bundleEntry `json:"entries"`
		Status  int           `json:"status"`
		Code    string        `json:"code"`
	} `json:"refused"`
}

func readTransferCases( t *testing.T ) ( cases transferCases ) {
	t.Helper()
	raw , err := os.ReadFile( "../models/testdata/transfer_cases.json" )
	if err != nil { t.Fatal( err ) }
	if err = json.Unmarshal( raw , &cases ); err != nil { t.Fatal( err ) }
	if len( cases.Refused ) == 0 || len( cases.Valid.Entries ) == 0 { t.Fatal( "no cases" ) }
	return
}

// stagedBytes is every file on disk in store's uploads and storage, by name.
func stagedBytes( t *testing.T , store *db.Store ) ( names []string ) {
	t.Helper()
	for _ , directory := range []string{ store.UploadsDir() , store.FilesDir() } {
		entries , err := os.ReadDir( directory )
		if errors.Is( err , os.ErrNotExist ) { continue }
		if err != nil { t.Fatal( err ) }
		for _ , entry := range entries { names = append( names , entry.Name() ) }
	}
	return
}

func TestEveryBundleCaseIsReadTheSameWay( t *testing.T ) {
	cases := readTransferCases( t )
	// One account takes every refused bundle: none may leave anything.
	refusing := newFilesFixture( t )
	bob , _ := models.CreateUser( refusing.store , "Bob" , models.RoleUser )
	for _ , each := range cases.Refused {
		t.Run( each.Name , func( t *testing.T ) {
			fixture := refusing
			bundle := []byte{}
			if each.RawText != nil { bundle = []byte( *each.RawText ) } else { bundle = packBundle( t , each.Entries ) }
			for _ , query := range []string{ "dry_run=true" , "" } {
				status , reply := importBundle( t , fixture.app , fixture.signIn( t , fixture.owner.ID ) , "" , bob.ID , query , bundle )
				if status != each.Status || reply[ "code" ] != each.Code { t.Fatalf( "%s?%s: %d %v, want %d %s" , each.Name , query , status , reply , each.Status , each.Code ) }
				if each.Code == apidoc.CodeUnknownPart && strings.Contains( reply[ "error" ].( string ) , "zz_unknown_part" ) == false { t.Fatalf( "the message does not name the part: %v" , reply ) }
			}
			if files , _ := models.ListFiles( fixture.store , bob.ID ); len( files ) != 0 { t.Fatalf( "a refused bundle left %v" , files ) }
			if left := stagedBytes( t , fixture.store ); len( left ) != 0 { t.Fatalf( "a refused bundle left bytes: %v" , left ) }
		} )
	}

	t.Run( cases.Valid.Name , func( t *testing.T ) {
		fixture := newFilesFixture( t )
		bob , _ := models.CreateUser( fixture.store , "Bob" , models.RoleUser )
		owner := fixture.signIn( t , fixture.owner.ID )
		bundle := packBundle( t , cases.Valid.Entries )
		expect := cases.Valid.Expect
		for _ , query := range []string{ "dry_run=true" , "" } {
			status , reply := importBundle( t , fixture.app , owner , "" , bob.ID , query , bundle )
			got := part( t , reply , expect.Part.Name )
			if status != expect.Status || got[ "imported" ] != float64( expect.Part.Imported ) || got[ "merged" ] != float64( expect.Part.Merged ) || got[ "skipped" ] != float64( expect.Part.Skipped ) {
				t.Fatalf( "?%s: %d %v" , query , status , reply )
			}
			if query == "" { continue }
			if files , _ := models.ListFiles( fixture.store , bob.ID ); len( files ) != 0 { t.Fatalf( "a dry run wrote %v" , files ) }
			if left := stagedBytes( t , fixture.store ); len( left ) != 0 { t.Fatalf( "a dry run staged %v" , left ) }
		}
		files , _ := models.ListFiles( fixture.store , bob.ID )
		if len( files ) != len( expect.Files ) { t.Fatalf( "files %v" , files ) }
		browser := fixture.signIn( t , bob.ID )
		for index , wanted := range expect.Files {
			file := files[ index ]
			if file.Name != wanted.Name || file.Type != wanted.Type || file.Size != wanted.Size || file.CreatedAt.UTC().Format( "2006-01-02T15:04:05Z07:00" ) != wanted.CreatedAt || file.ID == "f1src" {
				t.Fatalf( "%+v, want %+v" , file , wanted )
			}
			response , body := raw( t , browser , http.MethodGet , "/api/files/" + file.ID + "/download" , nil , nil )
			if response.StatusCode != fiber.StatusOK || string( body ) != wanted.Content { t.Fatalf( "%d %q" , response.StatusCode , body ) }
		}
		if left := stagedBytes( t , fixture.store ); len( left ) != len( expect.Files ) { t.Fatalf( "bytes on disk: %v" , left ) }
	} )
}

// Files come back in another instance with new ids and keys, and open.
func TestFilesMoveWithTheirOwnIDsAndKeys( t *testing.T ) {
	fixture := newFilesFixture( t )
	_ , other_store , _ := secondInstance( t , fixture )
	alice := fixture.signIn( t , fixture.alice.ID )
	content := bytes.Repeat( []byte( "0123456789" ) , 200000 )
	original := uploaded( t , alice , "notes.txt" , content )
	small := uploaded( t , alice , "empty.txt" , []byte{} )
	arrival , _ := models.CreateUser( other_store , "Alice" , models.RoleUser )
	other_owner_id , err := models.OwnerID( other_store )
	if err != nil { t.Fatal( err ) }

	status , bundle , reply := exportBundle( t , fixture.app , fixture.signIn( t , fixture.owner.ID ) , "" , fixture.alice.ID )
	if status != fiber.StatusOK { t.Fatalf( "%d %v" , status , reply ) }
	names , contents := unpackBundle( t , bundle )
	if names[ 0 ] != "manifest.json" || bytes.Equal( contents[ "files/" + original ] , content ) == false || len( contents[ "files/" + small ] ) != 0 { t.Fatalf( "entries %v" , names ) }
	seen_parts := false
	for _ , name := range names {
		if strings.HasPrefix( name , "parts/" ) { seen_parts = true }
		if strings.HasPrefix( name , "files/" ) && seen_parts { t.Fatalf( "a file after the records: %v" , names ) }
	}
	if bytes.Contains( contents[ "parts/files.jsonl" ] , []byte( `"key"` ) ) { t.Fatalf( "a file key left: %s" , contents[ "parts/files.jsonl" ] ) }

	other_seat := signInTo( t , fixture , other_store , other_owner_id )
	status , reply = importBundle( t , fixture.app , other_seat , "" , arrival.ID , "" , bundle )
	if status != fiber.StatusOK || part( t , reply , "files" )[ "imported" ] != float64( 2 ) { t.Fatalf( "%d %v" , status , reply ) }
	moved , _ := models.ListFiles( other_store , arrival.ID )
	source , _ := models.GetFile( fixture.store , original )
	var arrived *models.File
	for _ , file := range moved {
		if file.Name == "notes.txt" { arrived = file }
	}
	if len( moved ) != 2 || arrived == nil || arrived.ID == source.ID || arrived.Key == source.Key || arrived.Size != source.Size || arrived.CreatedAt.Equal( source.CreatedAt ) == false { t.Fatalf( "moved %+v from %+v" , arrived , source ) }
	response , body := raw( t , signInTo( t , fixture , other_store , arrival.ID ) , http.MethodGet , "/api/files/" + arrived.ID + "/download" , nil , nil )
	if response.StatusCode != fiber.StatusOK || bytes.Equal( body , content ) == false { t.Fatalf( "%d, %d bytes" , response.StatusCode , len( body ) ) }
	if entries , _ := os.ReadDir( other_store.UploadsDir() ); len( entries ) != 0 { t.Fatalf( "staged bytes left: %v" , entries ) }
	// The source still has its own.
	if files , _ := models.ListFiles( fixture.store , fixture.alice.ID ); len( files ) != 2 { t.Fatalf( "the source changed: %v" , files ) }
}

// A part that fails after the files arrived leaves no file and no bytes.
func TestAFailedImportLeavesNoStagedBytes( t *testing.T ) {
	fixture := newFilesFixture( t )
	bob , _ := models.CreateUser( fixture.store , "Bob" , models.RoleUser )
	alice := fixture.signIn( t , fixture.alice.ID )
	uploaded( t , alice , "notes.txt" , bytes.Repeat( []byte( "x" ) , 1 << 20 ) )
	t.Cleanup( models.RegisterUserData( models.UserData{ Name: "broken" , Copy: copyTestNotes ,
		Export: func( tx *db.Tx , user *models.User , out *models.PartWriter ) error { return out.Write( map[ string ]any{ "id": 1 } ) } ,
		Import: func( *db.Tx , *models.User , *models.PartReader , *models.IDMap , models.CopyOptions ) ( models.PartReport , error ) {
			return models.PartReport{} , errors.New( "broken on purpose" )
		} } ) )
	before := stagedBytes( t , fixture.store )
	owner := fixture.signIn( t , fixture.owner.ID )
	_ , bundle , _ := exportBundle( t , fixture.app , owner , "" , fixture.alice.ID )
	if status , reply := importBundle( t , fixture.app , owner , "" , bob.ID , "" , bundle ); status != fiber.StatusInternalServerError { t.Fatalf( "%d %v" , status , reply ) }
	if files , _ := models.ListFiles( fixture.store , bob.ID ); len( files ) != 0 { t.Fatalf( "a failed import left %v" , files ) }
	if after := stagedBytes( t , fixture.store ); len( after ) != len( before ) { t.Fatalf( "bytes before %v, after %v" , before , after ) }
}

// The instance's storage_bytes holds an import; the account's quota does not.
func TestAnImportIsHeldToTheInstanceStorage( t *testing.T ) {
	fixture := newFilesFixture( t )
	bob , _ := models.CreateUser( fixture.store , "Bob" , models.RoleUser )
	alice := fixture.signIn( t , fixture.alice.ID )
	uploaded( t , alice , "notes.txt" , bytes.Repeat( []byte( "x" ) , 100000 ) )
	owner := fixture.signIn( t , fixture.owner.ID )
	_ , bundle , _ := exportBundle( t , fixture.app , owner , "" , fixture.alice.ID )
	// Bob's own quota is smaller than the file: an admin's move is not held
	// to it.
	fixture.cfg.Files.QuotaBytesPerUser = 1000
	if status , reply := importBundle( t , fixture.app , owner , "" , bob.ID , "" , bundle ); status != fiber.StatusOK || part( t , reply , "files" )[ "imported" ] != float64( 1 ) { t.Fatalf( "%d %v" , status , reply ) }
	instance , found := fixture.handlers.Instances.Get( fixture.store.Scope() )
	if found == false { t.Fatal( "no instance" ) }
	if err := fixture.handlers.Instances.SetLimits( instance.IID , instances.Limits{ StorageBytes: 250000 } ); err != nil { t.Fatal( err ) }
	carl , _ := models.CreateUser( fixture.store , "Carl" , models.RoleUser )
	before := stagedBytes( t , fixture.store )
	if status , reply := importBundle( t , fixture.app , owner , "" , carl.ID , "" , bundle ); status != fiber.StatusRequestEntityTooLarge || reply[ "code" ] != apidoc.CodeInstanceQuota { t.Fatalf( "%d %v" , status , reply ) }
	if after := stagedBytes( t , fixture.store ); len( after ) != len( before ) { t.Fatalf( "bytes before %v, after %v" , before , after ) }
}

// AUTH-89: a moved delete takes the account's files, bytes included, once
// it has committed; a plain delete leaves them to the sweep (AUTH-24).
func TestAMovedDeleteTakesTheFilesAndTheirBytes( t *testing.T ) {
	fixture := newFilesFixture( t )
	bob , _ := models.CreateUser( fixture.store , "Bob" , models.RoleUser )
	moved := uploaded( t , fixture.signIn( t , fixture.alice.ID ) , "notes.txt" , []byte( "hello" ) )
	kept := uploaded( t , fixture.signIn( t , bob.ID ) , "notes.txt" , []byte( "hello" ) )
	owner := fixture.signIn( t , fixture.owner.ID )
	for _ , each := range []struct {
		user  uint64
		body  fiber.Map
	}{ { fixture.alice.ID , fiber.Map{ "moved": true } } , { bob.ID , fiber.Map{} } } {
		if status , reply := send( t , owner , "/api/admin/users/" + idText( each.user ) + "/delete" , each.body ); status != fiber.StatusOK { t.Fatalf( "%d %v" , status , reply ) }
	}
	on_disk := map[ string ]bool{}
	for _ , name := range stagedBytes( t , fixture.store ) { on_disk[ name ] = true }
	if _ , err := models.GetFile( fixture.store , moved ); errors.Is( err , db.ErrNotFound ) == false || on_disk[ moved ] { t.Fatalf( "the moved account's file stayed: %v %v" , err , on_disk ) }
	if _ , err := models.GetFile( fixture.store , kept ); err != nil || on_disk[ kept ] == false { t.Fatalf( "a plain delete took the file: %v %v" , err , on_disk ) }
}
