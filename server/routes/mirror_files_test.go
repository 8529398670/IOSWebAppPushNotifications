package routes

import (
	bytes "bytes"
	http "net/http"
	testing "testing"

	fiber "github.com/gofiber/fiber/v3"

	models "ipb/server/models"
)

// The files part of a mirror (models/mirror_files.go): a new file is copied
// with its own id and key; after that its name and deleted mark follow.

func TestMirroredFilesFollowTheirOriginals( t *testing.T ) {
	fixture := newFilesFixture( t )
	bob , _ := models.CreateUser( fixture.store , "Bob" , models.RoleUser )
	alice := fixture.signIn( t , fixture.alice.ID )
	content := bytes.Repeat( []byte( "mirror" ) , 200000 )
	original := uploaded( t , alice , "notes.txt" , content )
	bob_browser := fixture.signIn( t , bob.ID )
	uploaded( t , bob_browser , "notes.txt" , []byte( "bob's own" ) )
	owner := fixture.signIn( t , fixture.owner.ID )

	mirror := makeMirror( t , owner , fiber.Map{ "from_user_id": fixture.alice.ID , "to_user_id": bob.ID } )
	if got := mirrorPart( t , mirror , "files" ); got[ "copied" ] != float64( 1 ) { t.Fatalf( "%v" , mirror ) }
	copyOf := func() ( found *models.File ) {
		files , _ := models.ListFiles( fixture.store , bob.ID )
		for _ , file := range files {
			if file.Name != "notes.txt" { found = file }
		}
		return
	}
	copied := copyOf()
	source , _ := models.GetFile( fixture.store , original )
	if copied == nil || copied.Name != "notes (from Alice).txt" || copied.ID == source.ID || copied.Key == source.Key { t.Fatalf( "%+v" , copied ) }
	response , body := raw( t , bob_browser , http.MethodGet , "/api/files/" + copied.ID + "/download" , nil , nil )
	if response.StatusCode != fiber.StatusOK || bytes.Equal( body , content ) == false { t.Fatalf( "%d, %d bytes" , response.StatusCode , len( body ) ) }

	// A rename follows.
	if status , reply := send( t , alice , "/api/files/" + original + "/rename" , fiber.Map{ "name": "plans.txt" } ); status != fiber.StatusOK { t.Fatalf( "%d %v" , status , reply ) }
	sync := func() map[ string ]any {
		status , reply := send( t , owner , "/api/admin/mirrors/" + idText( uint64( mirror[ "id" ].( float64 ) ) ) + "/sync" , fiber.Map{} )
		if status != fiber.StatusOK { t.Fatalf( "%d %v" , status , reply ) }
		return mirrorPart( t , reply[ "mirror" ].( map[ string ]any ) , "files" )
	}
	if got := sync(); got[ "updated" ] != float64( 1 ) { t.Fatalf( "%v" , got ) }
	if copied = copyOf(); copied.Name != "plans.txt" { t.Fatalf( "%+v" , copied ) }
	// So does a delete, which is soft, and the restore.
	if status , reply := send( t , alice , "/api/files/" + original + "/delete" , fiber.Map{} ); status != fiber.StatusOK { t.Fatalf( "%d %v" , status , reply ) }
	sync()
	if copied = copyOf(); copied != nil && copied.Deleted() == false { t.Fatalf( "%+v" , copied ) }
	if status , reply := send( t , alice , "/api/files/" + original + "/restore" , fiber.Map{} ); status != fiber.StatusOK { t.Fatalf( "%d %v" , status , reply ) }
	sync()
	if copied = copyOf(); copied == nil || copied.Deleted() { t.Fatalf( "%+v" , copied ) }
}
