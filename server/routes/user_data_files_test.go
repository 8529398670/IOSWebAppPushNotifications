package routes

import (
	bytes "bytes"
	http "net/http"
	testing "testing"

	fiber "github.com/gofiber/fiber/v3"

	models "ipb/server/models"
)

// The files part of a copy (models/user_data_files.go): a new record, a new
// id and a new file key for each file, the bytes sealed again under it, so
// either copy outlives the other.

func TestCopiedFilesGetTheirOwnIDsAndKeys( t *testing.T ) {
	fixture := newFilesFixture( t )
	bob , _ := models.CreateUser( fixture.store , "Bob" , models.RoleUser )
	alice := fixture.signIn( t , fixture.alice.ID )
	content := bytes.Repeat( []byte( "0123456789" ) , 300000 )
	original := uploaded( t , alice , "notes.txt" , content )
	bob_browser := fixture.signIn( t , bob.ID )
	uploaded( t , bob_browser , "notes.txt" , []byte( "bob's own" ) )
	owner := fixture.signIn( t , fixture.owner.ID )

	// A dry run counts the file and writes nothing.
	status , reply := send( t , owner , copyPath( bob.ID ) , fiber.Map{ "from_user_id": fixture.alice.ID , "dry_run": true } )
	if status != fiber.StatusOK || part( t , reply , "files" )[ "copied" ] != float64( 1 ) { t.Fatalf( "%d %v" , status , reply ) }
	if files , _ := models.ListFiles( fixture.store , bob.ID ); len( files ) != 1 { t.Fatalf( "a dry run wrote %v" , files ) }

	status , reply = send( t , owner , copyPath( bob.ID ) , fiber.Map{ "from_user_id": fixture.alice.ID , "on_name_clash": "merge" } )
	got := part( t , reply , "files" )
	if status != fiber.StatusOK || got[ "copied" ] != float64( 1 ) || got[ "merged" ] != float64( 0 ) { t.Fatalf( "%d %v" , status , reply ) }
	files , _ := models.ListFiles( fixture.store , bob.ID )
	var copied *models.File
	for _ , file := range files {
		if file.Name == "notes (from Alice).txt" { copied = file }
	}
	source , _ := models.GetFile( fixture.store , original )
	if copied == nil || copied.ID == source.ID || copied.Key == source.Key || copied.Size != source.Size { t.Fatalf( "copied %+v from %+v (all: %v)" , copied , source , files ) }

	// Bob reads his copy, which has its own path on disk; deleting Alice's
	// leaves it whole.
	if status , reply = send( t , alice , "/api/files/" + original + "/delete" , fiber.Map{} ); status != fiber.StatusOK { t.Fatalf( "%d %v" , status , reply ) }
	response , body := raw( t , bob_browser , http.MethodGet , "/api/files/" + copied.ID + "/download" , nil , nil )
	if response.StatusCode != fiber.StatusOK || bytes.Equal( body , content ) == false { t.Fatalf( "%d, %d bytes" , response.StatusCode , len( body ) ) }
}
