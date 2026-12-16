package routes

import (
	http "net/http"
	strings "strings"
	testing "testing"
	time "time"

	fiber "github.com/gofiber/fiber/v3"

	apidoc "ipb/server/apidoc"
	db "ipb/server/db"
	models "ipb/server/models"
)

// View links (portal contract capability view_links, spec AUTH-62..68): an
// account opened read-only, with no sign-in.

// openView opens a view path in a new browser, and says whether it worked.
func ( fixture *authFixture ) openView( t *testing.T , view_path string ) ( client *browser , status int ) {
	t.Helper()
	client = fixture.browser()
	status , _ = client.post( t , "/api/view" , fiber.Map{ "credential": strings.TrimPrefix( view_path , "/view/" ) } )
	return
}

func TestAViewLinkShowsTheAccountReadOnly( t *testing.T ) {
	fixture := newAuthFixture( t )
	alice := fixture.signIn( t , fixture.alice.ID )
	status , made := send( t , alice , "/api/account/view-links" , fiber.Map{ "label": "for Mum" , "show_banner": true } )
	if status != fiber.StatusOK { t.Fatalf( "%d %v" , status , made ) }
	view_path , _ := made[ "view_path" ].( string )
	if strings.HasPrefix( view_path , "/view/" ) == false { t.Fatalf( "%v" , made ) }
	link := made[ "link" ].( map[ string ]any )
	if link[ "label" ] != "for Mum" || link[ "max_uses" ] != float64( 0 ) || link[ "expires_at" ] == nil || link[ "live" ] != true { t.Fatalf( "%v" , link ) }

	viewer , status := fixture.openView( t , view_path )
	if status != fiber.StatusOK { t.Fatalf( "open: %d" , status ) }
	status , me := viewer.do( t , http.MethodGet , "/api/me" , nil )
	viewing , _ := me[ "viewing" ].( map[ string ]any )
	if status != fiber.StatusOK || me[ "id" ] != float64( fixture.alice.ID ) || me[ "role" ] != models.RoleViewer || viewing[ "label" ] != "for Mum" {
		t.Fatalf( "%d %v" , status , me )
	}
	// Writes are refused, and so is a look at how the account signs in.
	if status , reply := send( t , viewer , "/api/account/view-links" , fiber.Map{} ); status != fiber.StatusForbidden || reply[ "code" ] != apidoc.CodeViewOnly { t.Fatalf( "write: %d %v" , status , reply ) }
	for _ , path := range []string{ "/api/account/sessions" , "/api/account/view-links" , "/api/keys" } {
		if status , reply := viewer.do( t , http.MethodGet , path , nil ); status != fiber.StatusForbidden || reply[ "code" ] != apidoc.CodeViewOnly { t.Errorf( "%s: %d %v" , path , status , reply ) }
	}
	if status , reply := send( t , viewer , "/api/account/sessions/revoke-others" , fiber.Map{} ); status != fiber.StatusForbidden { t.Fatalf( "revoke others: %d %v" , status , reply ) }
	// Signing out is allowed.
	if status , reply := send( t , viewer , "/api/logout" , fiber.Map{} ); status != fiber.StatusOK { t.Fatalf( "logout: %d %v" , status , reply ) }
	if viewer.signedIn( t ) { t.Fatal( "still viewing after signing out" ) }
	// Alice is untouched.
	if alice.signedIn( t ) == false { t.Fatal( "the account's own session ended" ) }
	if status , _ := fixture.browser().post( t , "/api/view" , fiber.Map{ "credential": "nope.nope" } ); status != fiber.StatusBadRequest { t.Fatalf( "a bad link: %d" , status ) }
}

func TestRevokingOrExpiringAViewLinkEndsItsViews( t *testing.T ) {
	fixture := newAuthFixture( t )
	alice := fixture.signIn( t , fixture.alice.ID )
	_ , made := send( t , alice , "/api/account/view-links" , fiber.Map{ "max_uses": 2 } )
	view_path := made[ "view_path" ].( string )
	link_id := made[ "link" ].( map[ string ]any )[ "id" ].( string )
	first , _ := fixture.openView( t , view_path )
	second , _ := fixture.openView( t , view_path )
	if _ , status := fixture.openView( t , view_path ); status != fiber.StatusBadRequest { t.Fatalf( "a third visit: %d" , status ) }
	// Used up, it opens no more, and the views it opened stay.
	if first.signedIn( t ) == false || second.signedIn( t ) == false { t.Fatal( "a used-up link ended its views" ) }
	status , reply := send( t , alice , "/api/account/view-links/" + link_id + "/revoke" , fiber.Map{} )
	if status != fiber.StatusOK || reply[ "ended" ] != float64( 2 ) { t.Fatalf( "%d %v" , status , reply ) }
	if first.signedIn( t ) || second.signedIn( t ) { t.Fatal( "a revoked link's views are still open" ) }

	_ , made = send( t , alice , "/api/account/view-links" , fiber.Map{} )
	viewer , _ := fixture.openView( t , made[ "view_path" ].( string ) )
	expired_id := made[ "link" ].( map[ string ]any )[ "id" ].( string )
	err := fixture.store.UpdateValue( db.BucketViewLinks , []byte( expired_id ) , func() any { return &models.ViewLink{} } , func( item any ) error {
		item.( *models.ViewLink ).ExpiresAt = time.Now().UTC().Add( -time.Minute )
		return nil
	} )
	if err != nil { t.Fatal( err ) }
	if viewer.signedIn( t ) { t.Fatal( "an expired link's view is still open" ) }
	// Someone else's link is not found.
	if status , _ := send( t , fixture.signIn( t , fixture.owner.ID ) , "/api/account/view-links/" + link_id + "/revoke" , fiber.Map{} ); status != fiber.StatusNotFound { t.Fatalf( "someone else's: %d" , status ) }
}

func TestAdminsMakeViewLinksByTheOwnerRule( t *testing.T ) {
	fixture := newAuthFixture( t )
	peer , _ := models.CreateUser( fixture.store , "Pia" , models.RoleAdmin )
	other , _ := models.CreateUser( fixture.store , "Oli" , models.RoleAdmin )
	admin := fixture.signIn( t , peer.ID )
	base := "/api/admin/users/"
	if status , reply := send( t , admin , base + idText( fixture.alice.ID ) + "/view-links" , fiber.Map{ "expires_in_minutes": 0 } ); status != fiber.StatusOK || reply[ "link" ].( map[ string ]any )[ "expires_at" ] != nil {
		t.Fatalf( "a user's: %d %v" , status , reply )
	}
	if status , reply := send( t , admin , base + idText( other.ID ) + "/view-links" , fiber.Map{} ); status != fiber.StatusForbidden || reply[ "code" ] != apidoc.CodeOwnerRequired { t.Fatalf( "another admin's: %d %v" , status , reply ) }
	if status , reply := send( t , admin , base + idText( fixture.owner.ID ) + "/view-links" , fiber.Map{} ); status != fiber.StatusForbidden { t.Fatalf( "the owner's: %d %v" , status , reply ) }
	if status , _ := send( t , admin , base + "9999/view-links" , fiber.Map{} ); status != fiber.StatusNotFound { t.Fatalf( "nobody's: %d" , status ) }
	if status , _ := send( t , admin , base + idText( fixture.alice.ID ) + "/view-links" , fiber.Map{ "max_uses": 5000 } ); status != fiber.StatusBadRequest { t.Fatalf( "too many uses: %d" , status ) }
	status , listed := admin.do( t , http.MethodGet , base + idText( fixture.alice.ID ) + "/view-links" , nil )
	links , _ := listed[ "links" ].( []any )
	if status != fiber.StatusOK || len( links ) != 1 { t.Fatalf( "%d %v" , status , listed ) }
	link_id := links[ 0 ].( map[ string ]any )[ "id" ].( string )
	if status , reply := send( t , admin , base + idText( fixture.alice.ID ) + "/view-links/" + link_id + "/revoke" , fiber.Map{} ); status != fiber.StatusOK { t.Fatalf( "revoke: %d %v" , status , reply ) }
	// An ordinary account is no admin.
	alice := fixture.signIn( t , fixture.alice.ID )
	if status , _ := send( t , alice , base + idText( peer.ID ) + "/view-links" , fiber.Map{} ); status != fiber.StatusForbidden { t.Fatalf( "a user: %d" , status ) }
}

func TestRevokingEverythingRevokesViewLinks( t *testing.T ) {
	fixture := newAuthFixture( t )
	alice := fixture.signIn( t , fixture.alice.ID )
	_ , made := send( t , alice , "/api/account/view-links" , fiber.Map{} )
	viewer , _ := fixture.openView( t , made[ "view_path" ].( string ) )
	if _ , err := models.RevokeAllCredentials( fixture.store , fixture.alice.ID , false ); err != nil { t.Fatal( err ) }
	if viewer.signedIn( t ) { t.Fatal( "a view outlived revoking everything" ) }
	if _ , status := fixture.openView( t , made[ "view_path" ].( string ) ); status != fiber.StatusBadRequest { t.Fatalf( "the link still opens: %d" , status ) }
}

// A link shows its banner and opens without a click only when made to
// (AUTH-77, AUTH-78). An automatic open of any other link spends nothing.
func TestAViewLinkOpensOnItsOwnOnlyWhenMadeTo( t *testing.T ) {
	fixture := newAuthFixture( t )
	alice := fixture.signIn( t , fixture.alice.ID )

	// The plain link: no banner, and the page must ask.
	_ , made := send( t , alice , "/api/account/view-links" , fiber.Map{ "label": "plain" } )
	plain := strings.TrimPrefix( made[ "view_path" ].( string ) , "/view/" )
	link := made[ "link" ].( map[ string ]any )
	if link[ "show_banner" ] != false || link[ "auto_open" ] != false { t.Fatalf( "%v" , link ) }
	if status , reply := fixture.browser().post( t , "/api/view" , fiber.Map{ "credential": plain , "auto": true } ); status != fiber.StatusConflict { t.Fatalf( "auto on a plain link: %d %v" , status , reply ) }
	_ , listed := alice.do( t , http.MethodGet , "/api/account/view-links" , nil )
	if uses := listed[ "links" ].( []any )[ 0 ].( map[ string ]any )[ "uses" ]; uses != float64( 0 ) { t.Fatalf( "the refused open spent a use: %v" , uses ) }
	viewer , status := fixture.openView( t , "/view/" + plain )
	if status != fiber.StatusOK { t.Fatalf( "open: %d" , status ) }
	_ , me := viewer.do( t , http.MethodGet , "/api/me" , nil )
	viewing := me[ "viewing" ].( map[ string ]any )
	if viewing[ "show_banner" ] != false || viewing[ "label" ] != "" { t.Fatalf( "a link without a banner told the visitor: %v" , viewing ) }

	// Opening on its own needs unlimited uses.
	if status , reply := send( t , alice , "/api/account/view-links" , fiber.Map{ "auto_open": true , "max_uses": 3 } ); status != fiber.StatusBadRequest { t.Fatalf( "auto_open with a limit: %d %v" , status , reply ) }

	// The link made for both opens with auto, and says so.
	status , made = send( t , alice , "/api/account/view-links" , fiber.Map{ "label": "both" , "show_banner": true , "auto_open": true } )
	if status != fiber.StatusOK { t.Fatalf( "%d %v" , status , made ) }
	both := strings.TrimPrefix( made[ "view_path" ].( string ) , "/view/" )
	visitor := fixture.browser()
	if status , reply := visitor.post( t , "/api/view" , fiber.Map{ "credential": both , "auto": true } ); status != fiber.StatusOK { t.Fatalf( "auto open: %d %v" , status , reply ) }
	_ , me = visitor.do( t , http.MethodGet , "/api/me" , nil )
	viewing = me[ "viewing" ].( map[ string ]any )
	if me[ "role" ] != models.RoleViewer || viewing[ "show_banner" ] != true || viewing[ "label" ] != "both" { t.Fatalf( "%v" , me ) }
}
