package routes

import (
	http "net/http"
	testing "testing"
	time "time"

	fiber "github.com/gofiber/fiber/v3"

	models "ipb/server/models"
)

// The ladder inside an instance (spec INST-26, INST-27), as a matrix: every
// kind of actor against every kind of account, for every action an admin
// takes on someone else's account.
//
//   - Nobody acts on the seat.
//   - Only the seat acts on an instance admin.
//   - An instance admin acts on admins and below; an admin on users and
//     viewers; a user on nobody (the 403 not_admin every admin route gives).

type ladderAction struct {
	name   string
	method string
	suffix string
	body   func( target *models.User ) fiber.Map
}

var ladderActions = []ladderAction{
	{ "rename" , http.MethodPost , "/rename" , func( *models.User ) fiber.Map { return fiber.Map{ "display_name": "Renamed" } } },
	{ "disable" , http.MethodPost , "/disabled" , func( *models.User ) fiber.Map { return fiber.Map{ "disabled": true } } },
	{ "revoke access" , http.MethodPost , "/revoke-access" , func( *models.User ) fiber.Map { return fiber.Map{} } },
	{ "delete" , http.MethodPost , "/delete" , func( *models.User ) fiber.Map { return fiber.Map{} } },
	{ "reissue login" , http.MethodPost , "/reissue-login" , func( *models.User ) fiber.Map { return fiber.Map{} } },
	{ "cancel login link" , http.MethodPost , "/cancel-login-link" , func( *models.User ) fiber.Map { return fiber.Map{} } },
	{ "expiry" , http.MethodPost , "/expiry" , func( *models.User ) fiber.Map { return fiber.Map{ "expires_at": time.Now().Add( 48 * time.Hour ).UTC().Format( time.RFC3339 ) } } },
	{ "role down" , http.MethodPost , "/role" , func( target *models.User ) fiber.Map { return fiber.Map{ "role": roleBelow( target ) } } },
	{ "reset two-factor" , http.MethodPost , "/reset-two-factor" , func( *models.User ) fiber.Map { return fiber.Map{} } },
	{ "sessions" , http.MethodGet , "/sessions" , nil },
}

func roleBelow( target *models.User ) ( role string ) {
	switch target.Role {
	case models.RoleInstanceAdmin:
		role = models.RoleAdmin
	case models.RoleAdmin:
		role = models.RoleUser
	case models.RoleUser:
		role = models.RoleViewer
	default:
		role = models.RoleUser
	}
	return
}

// rank is where an account stands on the ladder: the seat above everyone.
func rank( user *models.User ) ( result int ) {
	switch {
	case user.IsSeat():
		result = 5
	case user.Role == models.RoleInstanceAdmin:
		result = 4
	case user.Role == models.RoleAdmin:
		result = 3
	default:
		result = 1
	}
	return
}

// mayAct is the ladder as the spec states it.
func mayAct( actor *models.User , target *models.User ) ( allowed bool ) {
	switch {
	case target.IsSeat():
		allowed = false
	case actor.IsSeat():
		allowed = true
	case rank( actor ) < 3:
		allowed = false
	default:
		allowed = rank( actor ) > rank( target )
	}
	return
}

func TestTheLadderInsideAnInstance( t *testing.T ) {
	fixture := newAuthFixture( t )
	store := fixture.store
	seat := fixture.owner
	pia := instanceAdmin( t , store , "Pia" )
	adam , err := models.CreateUser( store , "Adam" , models.RoleAdmin )
	if err != nil { t.Fatal( err ) }
	actors := []*models.User{ seat , pia , adam , fixture.alice }
	clients := map[ uint64 ]*browser{}
	for _ , actor := range actors {
		clients[ actor.ID ] = &browser{ fixture: fixture , cookie: sessionCookie( t , store , fixture.cfg , actor.ID ) }
	}

	// A fresh account of each kind for every case, so one case's delete or
	// demotion never changes the next.
	target := func( kind string ) ( user *models.User ) {
		t.Helper()
		switch kind {
		case "seat":
			return seat
		case "instance admin":
			return instanceAdmin( t , store , "Other instance admin" )
		}
		role := map[ string ]string{ "admin": models.RoleAdmin , "user": models.RoleUser , "viewer": models.RoleViewer }[ kind ]
		user , err := models.CreateUser( store , "Target " + kind , role )
		if err != nil { t.Fatal( err ) }
		return
	}

	for _ , actor := range actors {
		client := clients[ actor.ID ]
		for _ , kind := range []string{ "seat" , "instance admin" , "admin" , "user" , "viewer" } {
			for _ , action := range ladderActions {
				victim := target( kind )
				// Your own account is your own business, with its own rules.
				if victim.ID == actor.ID { continue }
				path := "/api/admin/users/" + idText( victim.ID ) + action.suffix
				var status int
				var reply map[ string ]any
				if action.body == nil {
					status , reply = client.do( t , action.method , path , nil )
				} else {
					status , reply = send( t , client , path , action.body( victim ) )
				}
				what := actor.DisplayName + " -> " + kind + ": " + action.name
				allowed := mayAct( actor , victim )
				switch {
				case allowed && ( status < 200 || status > 299 ):
					t.Errorf( "%s: refused, %d %v" , what , status , reply )
				case allowed == false && status >= 200 && status <= 299:
					t.Errorf( "%s: allowed, %d %v" , what , status , reply )
				case allowed == false && rank( actor ) < 3 && ( status != fiber.StatusForbidden || reply[ "code" ] != "not_admin" ):
					t.Errorf( "%s: a non-admin should get 403 not_admin, got %d %v" , what , status , reply )
				case allowed == false && rank( actor ) >= 3 && status != fiber.StatusForbidden:
					t.Errorf( "%s: should be 403, got %d %v" , what , status , reply )
				}
				if allowed == false && kind != "seat" {
					// The refused change did not happen.
					after , err := models.GetUser( store , victim.ID )
					if err != nil || after.DisplayName != victim.DisplayName || after.Role != victim.Role || after.Disabled() != victim.Disabled() {
						t.Errorf( "%s: refused, but the account changed: %+v %v" , what , after , err )
					}
				}
			}
		}
	}
}

// Making someone an instance admin is the seat's alone (INST-27); an admin
// may still make a user an admin (AUTH-27).
func TestOnlyTheSeatPromotesToInstanceAdmin( t *testing.T ) {
	fixture := newAuthFixture( t )
	store := fixture.store
	pia := instanceAdmin( t , store , "Pia" )
	adam , _ := models.CreateUser( store , "Adam" , models.RoleAdmin )
	for _ , actor := range []*models.User{ pia , adam } {
		client := &browser{ fixture: fixture , cookie: sessionCookie( t , store , fixture.cfg , actor.ID ) }
		user , _ := models.CreateUser( store , "Climber" , models.RoleUser )
		status , reply := send( t , client , "/api/admin/users/" + idText( user.ID ) + "/role" , fiber.Map{ "role": models.RoleInstanceAdmin } )
		if status != fiber.StatusForbidden || reply[ "code" ] != "owner_required" { t.Errorf( "%s made an instance admin: %d %v" , actor.DisplayName , status , reply ) }
		if status , reply = send( t , client , "/api/admin/users/" + idText( user.ID ) + "/role" , fiber.Map{ "role": models.RoleAdmin } ); status != fiber.StatusOK { t.Errorf( "%s could not make an admin: %d %v" , actor.DisplayName , status , reply ) }
	}
	seat := &browser{ fixture: fixture , cookie: sessionCookie( t , store , fixture.cfg , fixture.owner.ID ) }
	user , _ := models.CreateUser( store , "Chosen" , models.RoleUser )
	if status , reply := send( t , seat , "/api/admin/users/" + idText( user.ID ) + "/role" , fiber.Map{ "role": models.RoleInstanceAdmin } ); status != fiber.StatusOK { t.Fatalf( "the seat: %d %v" , status , reply ) }
}

// What reaches outside the instance is the owner's (INST-28): an instance
// admin and an admin get the 404 an unknown route gets. The instance's own
// log is the instance admin's too (INST-29); never a plain admin's.
func TestContainerPowersAreTheOwnersAlone( t *testing.T ) {
	fixture := newAuthFixture( t )
	store := fixture.store
	pia := instanceAdmin( t , store , "Pia" )
	adam , _ := models.CreateUser( store , "Adam" , models.RoleAdmin )
	iid := store.Scope()
	container := []string{
		"/api/owner/instances" , "/api/owner/instances/" + iid + "/accounts" , "/api/owner/storage" ,
		"/api/owner/settings" ,
		"/api/owner/webhooks" ,
		"/api/owner/portal" ,
	}
	for _ , actor := range []*models.User{ pia , adam } {
		client := &browser{ fixture: fixture , cookie: sessionCookie( t , store , fixture.cfg , actor.ID ) }
		for _ , path := range container {
			if status , _ := client.do( t , http.MethodGet , path , nil ); status != fiber.StatusNotFound { t.Errorf( "%s GET %s: %d" , actor.DisplayName , path , status ) }
		}
		status , _ := client.do( t , http.MethodGet , "/api/owner/logs/days" , nil )
		if actor == adam && status != fiber.StatusNotFound { t.Errorf( "an admin read the log: %d" , status ) }
		for _ , path := range []string{
			"/api/owner/logs/prune" ,
			"/api/owner/instances/" + iid + "/export" ,
		} {
			if status , _ := send( t , client , path , fiber.Map{} ); status != fiber.StatusNotFound { t.Errorf( "%s POST %s: %d" , actor.DisplayName , path , status ) }
		}
	}
}

// The service account a control key made in this instance (ProjectPortal's,
// INST-33) stands where an admin stands, with one step more: it may reissue
// an instance admin's login link (instance_admin_sign_in, INST-26). Nothing
// else on an instance admin, and nothing on the seat.
func TestTheControlMadePortalOnTheLadder( t *testing.T ) {
	fixture := newAuthFixture( t )
	store := fixture.store
	key , _ , portal , err := models.ConnectPortalFromControl( store , models.DefaultPortalName , time.Hour )
	if err != nil { t.Fatal( err ) }
	targets := map[ string ]func() *models.User{
		"seat":           func() *models.User { return fixture.owner },
		"instance admin": func() *models.User { return instanceAdmin( t , store , "Other instance admin" ) },
		"admin":          func() *models.User { user , _ := models.CreateUser( store , "Target admin" , models.RoleAdmin ); return user },
		"user":           func() *models.User { user , _ := models.CreateUser( store , "Target user" , models.RoleUser ); return user },
	}
	for kind , make_target := range targets {
		for _ , action := range ladderActions {
			victim := make_target()
			path := "/api/admin/users/" + idText( victim.ID ) + action.suffix
			var body fiber.Map
			if action.body != nil { body = action.body( victim ) }
			status , reply := fixture.withKey( t , key , action.method , path , body )
			what := "the control-made portal -> " + kind + ": " + action.name
			allowed := mayAct( portal , victim ) || ( victim.IsInstanceAdmin() && action.suffix == "/reissue-login" )
			switch {
			case allowed && ( status < 200 || status > 299 ):
				t.Errorf( "%s: refused, %d %v" , what , status , reply )
			case allowed == false && status != fiber.StatusForbidden:
				t.Errorf( "%s: should be 403, got %d %v" , what , status , reply )
			}
		}
	}
}

